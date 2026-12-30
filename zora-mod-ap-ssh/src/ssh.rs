//! Lean read-only SSH runner invoking the system `ssh` binary with validated
//! arguments and no shell interpolation.
//!
//! Key-file auth is resolved strictly inside the module's confined `data/`
//! directory. `BatchMode=yes` prevents interactive prompts. Legacy RSA host/key
//! algorithms are added only when `allow_legacy_ssh_rsa` is explicitly enabled
//! (needed by older Dropbear servers such as the RD08).
//!
//! Destructive commands (`sta_kick`, `led_set`) are fail-closed: they return
//! `EACCES` unless writes are explicitly enabled and `ENOTSUP` unless the active
//! driver declares support. No built-in driver currently claims write support.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zora_module::{is_safe_relative_path, ErrorCode, ModuleError};

use crate::drivers::normalize_mac_token;

pub const DEFAULT_SSH_TIMEOUT_SECS: u64 = 5;
/// Keep SSH stdout comfortably below the 1 MiB L2 UDS frame cap.
pub const MAX_SSH_OUTPUT_BYTES: usize = 768 * 1024;

/// SSH target configuration for one access point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTarget {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub key_file: Option<String>,
}

fn default_ssh_port() -> u16 {
    22
}

impl SshTarget {
    pub fn new(host: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: 22,
            user: user.into(),
            key_file: None,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn with_key_file(mut self, key_file: impl Into<String>) -> Self {
        self.key_file = Some(key_file.into());
        self
    }
}

/// SSH execution policy. Writes and legacy RSA are both off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshPolicy {
    pub allow_writes: bool,
    pub allow_legacy_ssh_rsa: bool,
    pub timeout: Duration,
}

impl Default for SshPolicy {
    fn default() -> Self {
        Self {
            allow_writes: false,
            allow_legacy_ssh_rsa: false,
            timeout: Duration::from_secs(DEFAULT_SSH_TIMEOUT_SECS),
        }
    }
}

impl SshPolicy {
    pub fn with_timeout_ms(timeout_ms: u64) -> Self {
        Self {
            timeout: Duration::from_millis(timeout_ms.max(100)),
            ..Self::default()
        }
    }

    pub fn allow_writes(mut self, allow: bool) -> Self {
        self.allow_writes = allow;
        self
    }

    pub fn allow_legacy_ssh_rsa(mut self, allow: bool) -> Self {
        self.allow_legacy_ssh_rsa = allow;
        self
    }
}

/// Fixed read/write command set. Dynamic tokens are validated before use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshCommand {
    IwDev,
    QcaListSta { iface: String },
    IwStationDump { iface: String },
    SystemHealth,
    StaKick { iface: String, mac: String },
    LedSet { state: String },
}

impl SshCommand {
    pub fn is_write(&self) -> bool {
        matches!(self, Self::StaKick { .. } | Self::LedSet { .. })
    }

    pub fn action(&self) -> &'static str {
        match self {
            Self::IwDev => "iw_dev",
            Self::QcaListSta { .. } => "qca_list_sta",
            Self::IwStationDump { .. } => "iw_station_dump",
            Self::SystemHealth => "system_health",
            Self::StaKick { .. } => "sta_kick",
            Self::LedSet { .. } => "led_set",
        }
    }

    /// Build the single remote command argument passed to `ssh`. Every dynamic
    /// token is strictly validated; no shell metacharacters can enter.
    pub fn remote_command(&self) -> Result<String, ModuleError> {
        match self {
            Self::IwDev => Ok("iw dev".to_string()),
            Self::QcaListSta { iface } => {
                let iface = validate_iface(iface)?;
                Ok(format!("wlanconfig {iface} list sta"))
            }
            Self::IwStationDump { iface } => {
                let iface = validate_iface(iface)?;
                Ok(format!("iw dev {iface} station dump"))
            }
            Self::SystemHealth => Ok(
                "printf '__ZORA_UPTIME__\\n'; uptime; printf '__ZORA_FREE__\\n'; free -m; \
                 printf '__ZORA_THERMAL__\\n'; cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null"
                    .to_string(),
            ),
            Self::StaKick { iface, mac } => {
                let iface = validate_iface(iface)?;
                let mac = validate_mac(mac)?;
                Ok(format!("wlanconfig {iface} kickmac {mac}"))
            }
            Self::LedSet { .. } => Err(unsupported("led_set is not supported by any built-in driver")),
        }
    }
}

fn unsupported(message: impl Into<String>) -> ModuleError {
    ModuleError::new(
        ErrorCode::Enosys,
        format!("ENOTSUP: {}", message.into()),
    )
}

/// Strictly validate a hostname, IPv4, or IPv6 literal (optionally bracketed).
pub fn validate_host(raw: &str) -> Result<String, ModuleError> {
    let s = raw;
    if s.is_empty() || s.len() > 253 {
        return Err(ModuleError::einval("invalid SSH host length"));
    }
    if s.starts_with('-')
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ModuleError::einval("invalid SSH host"));
    }
    let inner = if let Some(stripped) = s.strip_prefix('[') {
        let Some(inner) = stripped.strip_suffix(']') else {
            return Err(ModuleError::einval("invalid bracketed SSH host"));
        };
        inner
    } else {
        s
    };
    if inner.is_empty() {
        return Err(ModuleError::einval("empty SSH host"));
    }
    let has_alnum = inner.bytes().any(|b| b.is_ascii_alphanumeric());
    if !has_alnum
        || !inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
    {
        return Err(ModuleError::einval("invalid SSH host characters"));
    }
    Ok(s.to_string())
}

/// Strictly validate an SSH user name.
pub fn validate_user(raw: &str) -> Result<String, ModuleError> {
    let s = raw;
    if s.is_empty()
        || s.len() > 32
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ModuleError::einval("invalid SSH user length"));
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
        return Err(ModuleError::einval("invalid SSH user"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ModuleError::einval("invalid SSH user characters"));
    }
    Ok(s.to_string())
}

/// Strictly validate a Linux wireless interface name.
pub fn validate_iface(raw: &str) -> Result<String, ModuleError> {
    let s = raw;
    if s.is_empty()
        || s.len() > 15
        || s.contains("..")
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ModuleError::einval("invalid interface name"));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ModuleError::einval("invalid interface name start"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ModuleError::einval("invalid interface name characters"));
    }
    Ok(s.to_string())
}

/// Strictly validate and normalize a unicast client MAC address.
pub fn validate_mac(raw: &str) -> Result<String, ModuleError> {
    let Some(mac) = normalize_mac_token(raw) else {
        return Err(ModuleError::einval("invalid MAC address"));
    };
    let first = u8::from_str_radix(&mac[0..2], 16)
        .map_err(|_| ModuleError::einval("invalid MAC address"))?;
    if first & 1 != 0 || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return Err(ModuleError::einval("MAC must be a unicast client address"));
    }
    Ok(mac)
}

/// Validate a key-file path relative to the confined `data/` directory.
/// Accepts either `id_ed25519` or `data/id_ed25519`; traversal/absolute paths
/// are rejected before touching the filesystem.
pub fn validate_key_file_rel(raw: &str) -> Result<String, ModuleError> {
    let s = raw;
    if s.is_empty()
        || s.len() > 128
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ModuleError::einval("invalid key_file path length"));
    }
    let rel = s.strip_prefix("data/").unwrap_or(s);
    if !is_safe_relative_path(rel) {
        return Err(ModuleError::einval(
            "key_file must be a safe relative path inside data/",
        ));
    }
    Ok(rel.to_string())
}

fn resolve_key_path(data_root: &Path, rel: &str) -> Result<PathBuf, ModuleError> {
    let root_meta = fs::symlink_metadata(data_root)
        .map_err(|e| ModuleError::from_io("stat module data dir", e))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(ModuleError::eacces(
            "module data dir must be a real directory",
        ));
    }
    let root_canon = fs::canonicalize(data_root)
        .map_err(|e| ModuleError::from_io("canonicalize module data dir", e))?;
    let rel_path = Path::new(rel);
    let components: Vec<_> = rel_path.components().collect();
    if components.is_empty() {
        return Err(ModuleError::einval("empty key_file path"));
    }
    let mut cur = root_canon.clone();
    for (idx, comp) in components.iter().enumerate() {
        let next = cur.join(comp);
        let is_leaf = idx + 1 == components.len();
        match fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ModuleError::eacces(
                        "SSH key_file path must not contain symlinks",
                    ));
                }
                if is_leaf {
                    if !meta.is_file() {
                        return Err(ModuleError::eacces(
                            "SSH key_file must be a regular file",
                        ));
                    }
                    let canon = fs::canonicalize(&next)
                        .map_err(|e| ModuleError::from_io("canonicalize SSH key file", e))?;
                    if !canon.starts_with(&root_canon) {
                        return Err(ModuleError::eacces(
                            "SSH key_file escapes confined data/ directory",
                        ));
                    }
                    return Ok(canon);
                }
                if !meta.is_dir() {
                    return Err(ModuleError::eacces(
                        "SSH key_file parent must be a real directory",
                    ));
                }
                cur = next;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if is_leaf {
                    // Allow a not-yet-created leaf inside an existing real directory;
                    // runtime SSH will fail cleanly if the key is still missing.
                    return Ok(next);
                }
                return Err(ModuleError::enoent(
                    "SSH key_file parent directory not found",
                ));
            }
            Err(e) => return Err(ModuleError::from_io("stat SSH key path", e)),
        }
    }
    Err(ModuleError::eacces("invalid SSH key path"))
}

fn ensure_known_hosts_file(data_root: &Path) -> Result<PathBuf, ModuleError> {
    let root_meta = fs::symlink_metadata(data_root)
        .map_err(|e| ModuleError::from_io("stat module data dir", e))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(ModuleError::eacces(
            "module data dir must be a real directory",
        ));
    }
    let root_canon = fs::canonicalize(data_root)
        .map_err(|e| ModuleError::from_io("canonicalize module data dir", e))?;
    let path = root_canon.join("known_hosts");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(ModuleError::eacces(
                "known_hosts must be a regular file (symlinks rejected)",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(ModuleError::from_io("stat known_hosts", e)),
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)
        .map_err(|e| ModuleError::from_io("open known_hosts", e))?;
    let meta = file
        .metadata()
        .map_err(|e| ModuleError::from_io("fstat known_hosts", e))?;
    if !meta.is_file() {
        return Err(ModuleError::eacces("known_hosts must be a regular file"));
    }
    drop(file);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| ModuleError::from_io("chmod known_hosts 0600", e))?;
    Ok(path)
}

#[derive(Debug, Clone)]
struct ValidatedTarget {
    host: String,
    port: u16,
    user: String,
    key_path: Option<PathBuf>,
    known_hosts_path: PathBuf,
}

impl ValidatedTarget {
    fn destination(&self) -> String {
        // OpenSSH CLI expects unbracketed IPv6 after `user@` (`user@::1`).
        let host = self
            .host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host);
        format!("{}@{}", self.user, host)
    }
}

/// SSH runner bound to one module's confined `data/` directory.
#[derive(Debug, Clone)]
pub struct SshRunner {
    data_root: PathBuf,
    policy: SshPolicy,
}

impl SshRunner {
    pub fn new(data_root: impl Into<PathBuf>, policy: SshPolicy) -> Self {
        Self {
            data_root: data_root.into(),
            policy,
        }
    }

    pub fn policy(&self) -> SshPolicy {
        self.policy
    }

    fn validate_target(&self, target: &SshTarget) -> Result<ValidatedTarget, ModuleError> {
        let host = validate_host(&target.host)?;
        let user = validate_user(&target.user)?;
        if target.port == 0 {
            return Err(ModuleError::einval("SSH port must be 1..=65535"));
        }
        let key_path = match target.key_file.as_deref() {
            Some(raw) => {
                let rel = validate_key_file_rel(raw)?;
                Some(resolve_key_path(&self.data_root, &rel)?)
            }
            None => None,
        };
        let known_hosts_path = ensure_known_hosts_file(&self.data_root)?;
        Ok(ValidatedTarget {
            host,
            port: target.port,
            user,
            key_path,
            known_hosts_path,
        })
    }

    /// Build validated `ssh` argv without invoking a shell.
    pub fn build_ssh_args(
        &self,
        target: &SshTarget,
        command: &SshCommand,
    ) -> Result<Vec<String>, ModuleError> {
        self.build_args(target, command)
    }

    /// Build validated `ssh` argv without invoking a shell.
    pub fn build_args(
        &self,
        target: &SshTarget,
        command: &SshCommand,
    ) -> Result<Vec<String>, ModuleError> {
        let vt = self.validate_target(target)?;
        let remote = command.remote_command()?;
        let timeout_secs = self.policy.timeout.as_secs().max(1);
        let mut args: Vec<String> = Vec::new();
        args.push("-T".to_string());
        // Ignore system/user ssh_config so ProxyCommand, ForwardAgent and other
        // host options cannot be injected from outside this module.
        args.push("-F".to_string());
        args.push("/dev/null".to_string());
        for option in [
            "BatchMode=yes".to_string(),
            "IdentitiesOnly=yes".to_string(),
            "StrictHostKeyChecking=accept-new".to_string(),
            format!(
                "UserKnownHostsFile={}",
                vt.known_hosts_path.to_string_lossy()
            ),
            format!("ConnectTimeout={timeout_secs}"),
        ] {
            args.push("-o".to_string());
            args.push(option);
        }
        if self.policy.allow_legacy_ssh_rsa {
            for option in [
                "HostKeyAlgorithms=+ssh-rsa",
                "PubkeyAcceptedAlgorithms=+ssh-rsa",
            ] {
                args.push("-o".to_string());
                args.push(option.to_string());
            }
        }
        if let Some(key_path) = &vt.key_path {
            args.push("-i".to_string());
            args.push(key_path.to_string_lossy().into_owned());
        }
        if vt.port != 22 {
            args.push("-p".to_string());
            args.push(vt.port.to_string());
        }
        args.push("--".to_string());
        args.push(vt.destination());
        args.push(remote);
        Ok(args)
    }

    /// Fail-closed write gate: `EACCES` when writes are disabled, `ENOTSUP`
    /// when the active driver does not support the requested action.
    pub fn authorize_write_action(
        &self,
        action: &str,
        driver_supports: bool,
    ) -> Result<(), ModuleError> {
        if !self.policy.allow_writes {
            return Err(ModuleError::eacces(format!(
                "write action '{action}' is disabled; explicit opt-in is required"
            )));
        }
        if !driver_supports {
            return Err(unsupported(format!(
                "driver does not support write action '{action}'"
            )));
        }
        Ok(())
    }

    pub fn run_read(
        &self,
        target: &SshTarget,
        command: &SshCommand,
    ) -> Result<String, ModuleError> {
        if command.is_write() {
            return Err(ModuleError::eacces(
                "read-only SSH runner rejects write commands",
            ));
        }
        self.run_command(target, command)
    }

    pub fn run_write_command(
        &self,
        target: &SshTarget,
        command: &SshCommand,
        driver_supports: bool,
    ) -> Result<String, ModuleError> {
        if !command.is_write() {
            return Err(ModuleError::einval(
                "run_write_command requires a write command",
            ));
        }
        self.authorize_write_action(command.action(), driver_supports)?;
        self.run_command(target, command)
    }

    fn run_command(
        &self,
        target: &SshTarget,
        command: &SshCommand,
    ) -> Result<String, ModuleError> {
        let args = self.build_args(target, command)?;
        let mut child = Command::new("ssh")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ModuleError::from_io("spawn ssh", e))?;

        let read_error = Arc::new(AtomicBool::new(false));
        let stdout_err_flag = Arc::clone(&read_error);
        let stdout_handle = child
            .stdout
            .take()
            .map(|pipe| {
                thread::spawn(move || {
                    let res = read_capped(pipe);
                    if res.is_err() {
                        stdout_err_flag.store(true, Ordering::Release);
                    }
                    res
                })
            })
            .ok_or_else(|| ModuleError::eio("ssh stdout pipe unavailable"))?;
        let stderr_err_flag = Arc::clone(&read_error);
        let stderr_handle = child
            .stderr
            .take()
            .map(|pipe| {
                thread::spawn(move || {
                    let res = read_capped(pipe);
                    if res.is_err() {
                        stderr_err_flag.store(true, Ordering::Release);
                    }
                    res
                })
            })
            .ok_or_else(|| ModuleError::eio("ssh stderr pipe unavailable"))?;

        let started = Instant::now();
        let status = loop {
            if read_error.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                let out_res = stdout_handle
                    .join()
                    .map_err(|_| ModuleError::eio("ssh stdout reader panicked"))?;
                let err_res = stderr_handle
                    .join()
                    .map_err(|_| ModuleError::eio("ssh stderr reader panicked"))?;
                if let Err(e) = out_res {
                    return Err(ModuleError::from_io("read ssh stdout", e));
                }
                if let Err(e) = err_res {
                    return Err(ModuleError::from_io("read ssh stderr", e));
                }
                return Err(ModuleError::eio("ssh output exceeded byte cap"));
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if started.elapsed() >= self.policy.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(ModuleError::new(
                            ErrorCode::Etimedout,
                            format!(
                                "ssh command '{}' timed out after {} ms",
                                command.action(),
                                self.policy.timeout.as_millis()
                            ),
                        ));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(ModuleError::from_io("wait ssh", e));
                }
            }
        };

        let stdout_bytes = stdout_handle
            .join()
            .map_err(|_| ModuleError::eio("ssh stdout reader panicked"))?
            .map_err(|e| ModuleError::from_io("read ssh stdout", e))?;
        let stderr_bytes = stderr_handle
            .join()
            .map_err(|_| ModuleError::eio("ssh stderr reader panicked"))?
            .map_err(|e| ModuleError::from_io("read ssh stderr", e))?;
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        if !status.success() {
            let detail: String = stderr.trim().chars().take(240).collect();
            return Err(ModuleError::eio(format!(
                "ssh command '{}' failed (exit {:?}): {}",
                command.action(),
                status.code(),
                detail
            )));
        }
        String::from_utf8(stdout_bytes)
            .map_err(|e| ModuleError::eio(format!("ssh stdout is not UTF-8: {e}")))
    }
}

fn read_capped<R: Read>(mut reader: R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_SSH_OUTPUT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ssh output exceeded {MAX_SSH_OUTPUT_BYTES} byte cap"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zora-ap-ssh-test-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    fn has_pair(args: &[String], first: &str, second: &str) -> bool {
        args.windows(2).any(|w| w[0] == first && w[1] == second)
    }

    #[test]
    fn ssh_args_enforce_batch_mode_and_legacy_rsa_toggle() {
        let root = temp_root("args");
        let key_rel = "id_ed25519";
        let key_path = root.join(key_rel);
        fs::write(&key_path, "synthetic-test-key-material").expect("write synthetic key");
        let target = SshTarget::new("192.0.2.10", "zora-test")
            .with_port(2222)
            .with_key_file("data/id_ed25519");

        let base_runner = SshRunner::new(&root, SshPolicy::default());
        let base_args = base_runner
            .build_args(&target, &SshCommand::QcaListSta { iface: "wlan0".into() })
            .expect("base args");
        assert!(has_pair(&base_args, "-F", "/dev/null"));
        assert!(has_pair(&base_args, "-o", "BatchMode=yes"));
        assert!(has_pair(&base_args, "-o", "IdentitiesOnly=yes"));
        let known_hosts = fs::canonicalize(root.join("known_hosts"))
            .expect("known_hosts created inside confined data dir");
        assert!(base_args
            .iter()
            .any(|a| a == &format!("UserKnownHostsFile={}", known_hosts.display())));
        let known_meta = fs::symlink_metadata(&known_hosts).expect("stat known_hosts");
        assert_eq!(known_meta.permissions().mode() & 0o777, 0o600);
        let canonical_key = fs::canonicalize(&key_path).expect("canonical key path");
        assert!(has_pair(
            &base_args,
            "-i",
            &canonical_key.to_string_lossy()
        ));
        assert!(has_pair(&base_args, "-p", "2222"));
        let dash_idx = base_args.iter().position(|a| a == "--").expect("-- separator");
        assert_eq!(base_args.get(dash_idx + 1).map(String::as_str), Some("zora-test@192.0.2.10"));
        assert_eq!(
            base_args.last().map(String::as_str),
            Some("wlanconfig wlan0 list sta")
        );
        assert!(!base_args.iter().any(|a| a.contains("ssh-rsa")));

        let legacy_runner = SshRunner::new(
            &root,
            SshPolicy {
                allow_legacy_ssh_rsa: true,
                ..SshPolicy::default()
            },
        );
        let legacy_args = legacy_runner
            .build_args(&target, &SshCommand::IwDev)
            .expect("legacy args");
        assert!(has_pair(
            &legacy_args,
            "-o",
            "HostKeyAlgorithms=+ssh-rsa"
        ));
        assert!(has_pair(
            &legacy_args,
            "-o",
            "PubkeyAcceptedAlgorithms=+ssh-rsa"
        ));
        assert_eq!(legacy_args.last().map(String::as_str), Some("iw dev"));

        // IPv6 destinations must be unbracketed for the OpenSSH CLI.
        let ipv6_target = SshTarget::new("[::1]", "zora-test");
        let ipv6_args = base_runner
            .build_args(&ipv6_target, &SshCommand::IwDev)
            .expect("ipv6 args");
        let dash = ipv6_args.iter().position(|a| a == "--").expect("--");
        assert_eq!(ipv6_args.get(dash + 1).map(String::as_str), Some("zora-test@::1"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_key_path_rejects_missing_intermediate_directory_with_enoent() {
        let root = temp_root("key-missing-dir");
        let runner = SshRunner::new(&root, SshPolicy::default());
        let target = SshTarget::new("192.0.2.10", "zora-test")
            .with_key_file("missing-dir/id_ed25519");
        let err = runner
            .build_args(&target, &SshCommand::IwDev)
            .expect_err("missing intermediate dir must fail");
        assert_eq!(err.code, ErrorCode::Enoent);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ssh_output_cap_is_below_uds_frame_limit_and_read_capped_rejects_overflow() {
        assert_eq!(MAX_SSH_OUTPUT_BYTES, 768 * 1024);
        const {
            assert!(MAX_SSH_OUTPUT_BYTES < zora_module::uds::MAX_FRAME_BYTES);
        }
        let mut too_big = std::io::repeat(b'x').take((MAX_SSH_OUTPUT_BYTES + 1) as u64);
        let err = read_capped(&mut too_big).expect_err("oversized output rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let mut exact = std::io::repeat(b'x').take(MAX_SSH_OUTPUT_BYTES as u64);
        assert_eq!(read_capped(&mut exact).expect("exact cap allowed").len(), MAX_SSH_OUTPUT_BYTES);
    }

    #[test]
    fn ssh_validation_rejects_injection_and_key_escape() {
        let root = temp_root("validate");
        let runner = SshRunner::new(&root, SshPolicy::default());
        let bad_targets = [
            SshTarget::new("192.0.2.10; rm -rf /", "root"),
            SshTarget::new("-oProxyCommand=evil", "root"),
            SshTarget::new("192.0.2.10", "root;id"),
            SshTarget::new("192.0.2.10", "-root"),
            SshTarget::new("192.0.2.10", "root").with_key_file("../outside"),
            SshTarget::new("192.0.2.10", "root").with_key_file("/etc/hostname"),
            SshTarget::new("192.0.2.10", "root").with_key_file("data/../outside"),
            SshTarget::new("192.0.2.10", "root").with_key_file("bad\\path"),
        ];
        for target in &bad_targets {
            assert!(
                runner.build_args(target, &SshCommand::IwDev).is_err(),
                "target should be rejected: {target:?}"
            );
        }
        for iface in ["wlan0; reboot", "wlan 0", "$(id)", "-wlan0", "wlan0\n"] {
            assert!(validate_iface(iface).is_err(), "iface rejected: {iface}");
        }
        assert!(validate_mac("02:00:00:00:00:01").is_ok());
        for mac in ["ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "not-a-mac", "02:00:00:00:00:01;id"] {
            assert!(validate_mac(mac).is_err(), "mac rejected: {mac}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn destructive_writes_fail_closed_by_default_and_when_unsupported() {
        let root = temp_root("writes");
        let target = SshTarget::new("192.0.2.10", "zora-test");
        let read_only = SshRunner::new(&root, SshPolicy::default());
        for action in ["sta_kick", "led_set"] {
            let err = read_only
                .authorize_write_action(action, true)
                .expect_err("writes disabled");
            assert_eq!(err.code, ErrorCode::Eacces);
            let err = read_only
                .run_write_command(
                    &target,
                    &SshCommand::StaKick {
                        iface: "wlan0".into(),
                        mac: "02:00:00:00:00:01".into(),
                    },
                    true,
                )
                .expect_err("write command disabled");
            assert_eq!(err.code, ErrorCode::Eacces);
        }
        let writable = SshRunner::new(
            &root,
            SshPolicy {
                allow_writes: true,
                ..SshPolicy::default()
            },
        );
        let err = writable
            .authorize_write_action("sta_kick", false)
            .expect_err("driver unsupported");
        assert_eq!(err.code, ErrorCode::Enosys);
        assert!(err.message.starts_with("ENOTSUP:"));
        let err = SshCommand::LedSet {
            state: "on".into(),
        }
        .remote_command()
        .expect_err("led_set unsupported");
        assert!(err.message.starts_with("ENOTSUP:"));
        let err = read_only
            .run_read(
                &target,
                &SshCommand::StaKick {
                    iface: "wlan0".into(),
                    mac: "02:00:00:00:00:01".into(),
                },
            )
            .expect_err("read runner rejects writes");
        assert_eq!(err.code, ErrorCode::Eacces);
        let _ = fs::remove_dir_all(&root);
    }
}
