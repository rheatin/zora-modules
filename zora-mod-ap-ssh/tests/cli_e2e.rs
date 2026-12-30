use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use zora_module::uds::{exchange, WireRequest, WireResponse, L2_PROTOCOL_VERSION};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zora-ap-ssh-cli-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp root");
        Self(path)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_for_socket(path: &Path, child: &mut std::process::Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("module binary exited before binding socket: {status}");
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("socket {} was not created in time", path.display());
}

#[test]
fn binary_serves_private_uds_frames_and_stops_cleanly() {
    let td = TempRoot::new("bin");
    let socket = td.0.join("run/module.sock");
    let data_root = td.0.join("module-root");
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let bin = env!("CARGO_BIN_EXE_zora-mod-ap-ssh");

    let mut child = Command::new(bin)
        .arg("--socket")
        .arg(&socket)
        .arg("--data-dir")
        .arg(&data_root)
        .arg("--fixture-dir")
        .arg(&fixture_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn module binary");

    wait_for_socket(&socket, &mut child);
    let socket_parent = socket.parent().expect("socket parent");
    let parent_meta = fs::symlink_metadata(socket_parent).expect("stat socket dir");
    assert_eq!(parent_meta.permissions().mode() & 0o777, 0o700);
    let socket_meta = fs::symlink_metadata(&socket).expect("stat socket");
    assert_eq!(socket_meta.permissions().mode() & 0o777, 0o600);

    let mut client = UnixStream::connect(&socket).expect("connect module socket");
    let hello = exchange(
        &mut client,
        &WireRequest::Hello {
            protocol: L2_PROTOCOL_VERSION,
        },
    )
    .expect("hello");
    match hello {
        WireResponse::Hello { id, kind, .. } => {
            assert_eq!(id, "zora.ap.ssh");
            assert_eq!(kind.as_str(), "l2");
        }
        other => panic!("unexpected hello response: {other:?}"),
    }

    let list = exchange(
        &mut client,
        &WireRequest::Read {
            action: "ap_list".into(),
            params: json!({}),
        },
    )
    .expect("ap_list");
    match list {
        WireResponse::Read { data } => {
            assert_eq!(data["count"], json!(1));
            assert_eq!(data["fixture_mode"], json!(true));
        }
        other => panic!("unexpected ap_list response: {other:?}"),
    }

    let stations = exchange(
        &mut client,
        &WireRequest::Read {
            action: "ap_stations".into(),
            params: json!({}),
        },
    )
    .expect("ap_stations");
    match stations {
        WireResponse::Read { data } => {
            assert_eq!(data["count"], json!(2));
        }
        other => panic!("unexpected ap_stations response: {other:?}"),
    }

    let stop = exchange(&mut client, &WireRequest::Stop).expect("stop");
    assert_eq!(stop, WireResponse::Stop { ok: true });

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait().expect("wait module binary") {
            Some(status) => break status,
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                panic!("module binary did not exit after stop");
            }
        }
    };
    assert!(status.success(), "module binary exited cleanly");
    assert!(!socket.exists(), "socket must be removed on clean shutdown");
}
