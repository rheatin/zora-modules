//! Standalone L2 UDS server for the `zora.ap.ssh` module.
//!
//! Usage:
//!   zora-mod-ap-ssh [--socket <path>] [--data-dir <dir>] [--fixture-dir <dir>]
//!                   [--allow-writes] [--allow-legacy-ssh-rsa] [--manifest]
//!
//! Defaults target the host broker socket layout `/run/zora-modules/<id>.sock`.
//! The socket directory is private `0700`, the socket is `0600`, Linux peers
//! are verified with `SO_PEERCRED`, connections are bounded, and `stop` shuts
//! the server down cleanly.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use zora_mod_ap_ssh::{
    module_manifest, run_background_roaming_poll, serve_connection_shared, ApModule,
    ApModuleConfig, MODULE_ID,
};
use zora_module::{
    peer_credentials_supported, set_socket_timeouts, verify_peer_credentials, ModuleContext,
    ZoraModule,
};

const MAX_CONNECTIONS: usize = 16;
const DEFAULT_SOCKET: &str = "/tmp/run/zora-modules/zora.ap.ssh.sock";
const DEFAULT_DATA_ROOT: &str = "/etc/zora/modules/zora.ap.ssh";

fn usage() -> ! {
    eprintln!(
        "usage: zora-mod-ap-ssh [--socket <path>] [--data-dir <dir>] [--fixture-dir <dir>] \
         [--allow-writes] [--allow-legacy-ssh-rsa] [--manifest]"
    );
    std::process::exit(2);
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{label} {} must not be a symlink",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("stat {label} {}: {e}", path.display())),
    }
}

fn prepare_private_socket_dir(socket: &Path) -> Result<PathBuf, String> {
    let parent = socket
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_not_symlink(parent, "socket parent")?;
    if let Some(grand) = parent.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_not_symlink(grand, "socket grandparent")?;
    }
    let uid = unsafe { libc::getuid() };
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "socket parent must be a real directory: {}",
                    parent.display()
                ));
            }
            if meta.uid() != uid {
                return Err(format!(
                    "socket parent {} is owned by uid {}, expected current uid {uid}",
                    parent.display(),
                    meta.uid()
                ));
            }
            // Tighten an existing owner-controlled directory to private 0700.
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod socket dir {}: {e}", parent.display()))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(parent)
                .map_err(|e| format!("create socket dir {}: {e}", parent.display()))?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod socket dir {}: {e}", parent.display()))?;
        }
        Err(e) => return Err(format!("stat socket dir {}: {e}", parent.display())),
    }
    ensure_not_symlink(parent, "socket parent")?;
    Ok(parent.to_path_buf())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
    let mut data_root = PathBuf::from(DEFAULT_DATA_ROOT);
    let mut fixture_dir: Option<PathBuf> = None;
    let mut allow_writes = false;
    let mut allow_legacy_ssh_rsa = false;
    let mut print_manifest = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let Some(path) = args.next() else { usage() };
                socket = PathBuf::from(path);
            }
            "--data-dir" => {
                let Some(path) = args.next() else { usage() };
                data_root = PathBuf::from(path);
            }
            "--fixture-dir" => {
                let Some(path) = args.next() else { usage() };
                fixture_dir = Some(PathBuf::from(path));
            }
            "--allow-writes" => allow_writes = true,
            "--allow-legacy-ssh-rsa" => allow_legacy_ssh_rsa = true,
            "--manifest" => print_manifest = true,
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }

    if print_manifest {
        println!(
            "{}",
            serde_json::to_string_pretty(&module_manifest()).expect("manifest serializes")
        );
        return;
    }

    unsafe {
        libc::umask(0o077);
    }
    if let Err(e) = prepare_private_socket_dir(&socket) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    if let Ok(meta) = fs::symlink_metadata(&socket) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(&socket);
        } else {
            eprintln!("refusing to replace non-socket path {}", socket.display());
            std::process::exit(1);
        }
    }
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {} failed: {e}", socket.display());
            std::process::exit(1);
        }
    };
    if let Err(e) = fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)) {
        eprintln!("chmod socket {} failed: {e}", socket.display());
        std::process::exit(1);
    }
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("set_nonblocking failed: {e}");
        std::process::exit(1);
    }

    let fixture_mode = fixture_dir.is_some();
    let config = ApModuleConfig {
        data_root: data_root.clone(),
        fixture_dir,
        allow_writes,
        allow_legacy_ssh_rsa,
    };
    let mut module = ApModule::new(config);
    let ctx = ModuleContext::new(&data_root, MODULE_ID);
    if let Err(e) = module.start(&ctx) {
        eprintln!("module start failed: {e}");
        std::process::exit(1);
    }
    let rpc_timeout_ms = module_manifest().limits.rpc_timeout_ms;
    let module = Arc::new(Mutex::new(module));
    let shutdown = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let verify_creds = peer_credentials_supported();

    let poll_handle = {
        let poll_module = Arc::clone(&module);
        let poll_shutdown = Arc::clone(&shutdown);
        thread::spawn(move || {
            let mut elapsed_sec = 0u64;
            while !poll_shutdown.load(Ordering::SeqCst) {
                for _ in 0..4 {
                    if poll_shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
                elapsed_sec = elapsed_sec.saturating_add(1);
                let (poll_sec, has_live) = {
                    let guard = poll_module.lock().unwrap_or_else(|e| e.into_inner());
                    (guard.roaming_poll_sec().max(5), guard.has_live_aps())
                };
                if elapsed_sec >= poll_sec {
                    elapsed_sec = 0;
                    if has_live && !poll_shutdown.load(Ordering::SeqCst) {
                        run_background_roaming_poll(&poll_module);
                    }
                }
            }
        })
    };

    eprintln!(
        "zora-mod-ap-ssh listening on {} (fixture_mode={}, writes={})",
        socket.display(),
        fixture_mode,
        allow_writes
    );

    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let current = active.fetch_add(1, Ordering::AcqRel);
                if current >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let module = Arc::clone(&module);
                let shutdown = Arc::clone(&shutdown);
                let active_guard = Arc::clone(&active);
                thread::spawn(move || {
                    struct ActiveGuard(Arc<AtomicUsize>);
                    impl Drop for ActiveGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = ActiveGuard(active_guard);
                    // On some platforms (e.g. BSD/macOS) accepted sockets inherit
                    // O_NONBLOCK from the listener; force blocking mode so socket
                    // timeouts work instead of returning EAGAIN immediately.
                    let _ = stream.set_nonblocking(false);
                    if verify_creds {
                        if let Err(e) = verify_peer_credentials(&stream, Some(uid), Some(gid)) {
                            eprintln!("peer rejected: {e}");
                            return;
                        }
                    } else {
                        // Portable stub on non-Linux: never fakes credentials.
                        let _ = verify_peer_credentials(&stream, None, None);
                    }
                    if let Err(e) = set_socket_timeouts(&stream, rpc_timeout_ms) {
                        eprintln!("set stream timeout failed: {e}");
                        return;
                    }
                    if let Err(e) = serve_connection_shared(stream, module, shutdown) {
                        eprintln!("connection error: {e}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                eprintln!("accept error: {e}");
                break;
            }
        }
    }
    shutdown.store(true, Ordering::SeqCst);
    let _ = poll_handle.join();
    let _ = fs::remove_file(&socket);
}
