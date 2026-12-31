//! Standalone L2 UDS server for the `zora.game.boost` module.
//!
//! Usage:
//!   zora-mod-game-boost [--socket <path>] [--data-dir <dir>]
//!                       [--fixture-dir <dir>] [--manifest]
//!
//! Defaults target `/tmp/run/zora-modules/zora.game.boost.sock` and
//! `/etc/zora/modules/zora.game.boost/data`. The socket directory is `0700`, the
//! socket is `0600`, Linux peers are verified via `SO_PEERCRED`, and `stop` /
//! `SIGTERM` shut down the 2s conntrack detector and nft table cleanly in < 200ms.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use zora_mod_game_boost::{
    module_manifest, serve_connection_shared, GameBoostConfig, GameBoostModule, MODULE_ID,
};
use zora_module::{
    peer_credentials_supported, set_socket_timeouts, verify_peer_credentials, ModuleContext,
    ZoraModule,
};

const MAX_CONNECTIONS: usize = 16;
const DEFAULT_SOCKET: &str = "/tmp/run/zora-modules/zora.game.boost.sock";
const DEFAULT_DATA_DIR: &str = "/etc/zora/modules/zora.game.boost/data";

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_term_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_term_signal as *const () as libc::sighandler_t,
        );
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: zora-mod-game-boost [--socket <path>] [--data-dir <dir>] \
         [--fixture-dir <dir>] [--manifest]"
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
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut fixture_dir: Option<PathBuf> = None;
    let mut print_manifest = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let Some(path) = args.next() else { usage() };
                socket = PathBuf::from(path);
            }
            "--data-dir" => {
                let Some(path) = args.next() else { usage() };
                data_dir = PathBuf::from(path);
            }
            "--fixture-dir" => {
                let Some(path) = args.next() else { usage() };
                fixture_dir = Some(PathBuf::from(path));
            }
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
    install_signal_handlers();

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
    let cfg = GameBoostConfig {
        data_dir: data_dir.clone(),
        fixture_dir,
    };
    let mut module = GameBoostModule::new(cfg);
    let ctx = ModuleContext::new(&data_dir, MODULE_ID);
    if let Err(e) = module.start(&ctx) {
        eprintln!("module start failed: {e}");
        let _ = fs::remove_file(&socket);
        std::process::exit(1);
    }

    let rpc_timeout_ms = module_manifest().limits.rpc_timeout_ms;
    let module = Arc::new(Mutex::new(module));
    let shutdown = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let verify_creds = peer_credentials_supported();

    eprintln!(
        "zora-mod-game-boost listening on {} (fixture_mode={})",
        socket.display(),
        fixture_mode
    );

    while !shutdown.load(Ordering::SeqCst) && !SIGNAL_STOP.load(Ordering::SeqCst) {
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
                    // Force blocking mode so socket timeouts work on macOS/BSD.
                    let _ = stream.set_nonblocking(false);
                    if verify_creds {
                        if let Err(e) = verify_peer_credentials(&stream, Some(uid), Some(gid)) {
                            eprintln!("peer rejected: {e}");
                            return;
                        }
                    } else {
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

    // Ensure background radar thread is joined and nft table is torn down cleanly
    // even when terminated via SIGTERM/SIGINT rather than WireRequest::Stop.
    let mut guard = module.lock().unwrap_or_else(|e| e.into_inner());
    let _ = guard.stop(&ctx);
    drop(guard);
    let _ = fs::remove_file(&socket);
}
