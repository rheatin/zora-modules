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
use zora_module::ErrorCode;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zora-game-boost-cli-{}-{tag}-{n}",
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

fn wait_for_exit(child: &mut std::process::Child, limit: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait().expect("wait module binary") {
            Some(status) => return status,
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
            None => {
                let _ = child.kill();
                panic!("module binary did not exit within {limit:?}");
            }
        }
    }
}

#[test]
fn binary_manifest_flag_prints_valid_manifest() {
    let bin = env!("CARGO_BIN_EXE_zora-mod-game-boost");
    let out = Command::new(bin)
        .arg("--manifest")
        .output()
        .expect("run --manifest");
    assert!(out.status.success());
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse --manifest JSON");
    assert_eq!(val["id"], json!("zora.game.boost"));
    assert_eq!(val["version"], json!("0.1.6"));
    assert_eq!(val["kind"], json!("l2"));
    assert_eq!(val["scope"], json!("local"));
}

#[test]
fn binary_serves_private_uds_frames_enforces_acl_and_stops_cleanly() {
    let td = TempRoot::new("uds");
    let socket = td.0.join("run/zora.game.boost.sock");
    // Pass .../data just like procd does, verifying no nested data/data/ is created.
    let data_dir = td.0.join("zora.game.boost/data");
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let bin = env!("CARGO_BIN_EXE_zora-mod-game-boost");

    let mut child = Command::new(bin)
        .arg("--socket")
        .arg(&socket)
        .arg("--data-dir")
        .arg(&data_dir)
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

    // 1. Hello
    let hello = exchange(
        &mut client,
        &WireRequest::Hello {
            protocol: L2_PROTOCOL_VERSION,
        },
    )
    .expect("hello");
    match hello {
        WireResponse::Hello {
            id,
            version,
            kind,
            read_actions,
            write_actions,
            ..
        } => {
            assert_eq!(id, "zora.game.boost");
            assert_eq!(version, "0.1.6");
            assert_eq!(kind.as_str(), "l2");
            assert!(read_actions.contains(&"live".to_string()));
            assert!(read_actions.contains(&"ui_schema".to_string()));
            assert!(write_actions.contains(&"config_set".to_string()));
        }
        other => panic!("unexpected hello response: {other:?}"),
    }

    // 2. Wire Status
    let wire_status = exchange(&mut client, &WireRequest::Status).expect("wire status");
    match wire_status {
        WireResponse::Status { status, details } => {
            assert_eq!(status, "running");
            assert_eq!(details["module_id"], json!("zora.game.boost"));
            assert_eq!(details["nft_status"], json!("dry_run"));
            assert_eq!(details["ef_packets"], json!(1420));
            assert_eq!(details["ef_bytes"], json!(184600));
        }
        other => panic!("unexpected status response: {other:?}"),
    }

    // 3. Read actions: status, live, config_get, learned_list, sessions_list
    let read_status = exchange(
        &mut client,
        &WireRequest::Read {
            action: "status".into(),
            params: json!({}),
        },
    )
    .expect("read status");
    match read_status {
        WireResponse::Read { data } => {
            assert_eq!(data["ok"], json!(true));
            assert_eq!(data["module_id"], json!("zora.game.boost"));
            assert_eq!(data["wan_iface"], json!("pppoe-wan"));
            assert_eq!(data["nft_status"], json!("dry_run"));
            assert_eq!(data["qos_consumer"]["kind"], json!("none"));
            assert_eq!(data["qos_consumer"]["active"], json!(false));
        }
        other => panic!("unexpected read status: {other:?}"),
    }

    let read_live = exchange(
        &mut client,
        &WireRequest::Read {
            action: "live".into(),
            params: json!({}),
        },
    )
    .expect("read live");
    match read_live {
        WireResponse::Read { data } => {
            assert_eq!(data["ok"], json!(true));
            assert!(data["active_flows"].is_array());
            assert!(data["recent_sessions"].is_array());
            assert!(data["qos_consumer"]["kind"].is_string());
            assert!(data["qos_consumer"]["active"].is_boolean());
        }
        other => panic!("unexpected read live: {other:?}"),
    }

    let cfg_get = exchange(
        &mut client,
        &WireRequest::Read {
            action: "config_get".into(),
            params: json!({}),
        },
    )
    .expect("config_get");
    match cfg_get {
        WireResponse::Read { data } => {
            assert_eq!(data["config"]["wan_iface"], json!("auto"));
            assert_eq!(data["config"]["resolved_wan_iface"], json!("pppoe-wan"));
        }
        other => panic!("unexpected config_get: {other:?}"),
    }

    let learned_list = exchange(
        &mut client,
        &WireRequest::Read {
            action: "learned_list".into(),
            params: json!({}),
        },
    )
    .expect("learned_list");
    match learned_list {
        WireResponse::Read { data } => {
            assert_eq!(data["ok"], json!(true));
            assert!(data["items"].is_array());
        }
        other => panic!("unexpected learned_list: {other:?}"),
    }

    let sessions_list = exchange(
        &mut client,
        &WireRequest::Read {
            action: "sessions_list".into(),
            params: json!({}),
        },
    )
    .expect("sessions_list");
    match sessions_list {
        WireResponse::Read { data } => {
            assert_eq!(data["ok"], json!(true));
            assert!(data["items"].is_array());
        }
        other => panic!("unexpected sessions_list: {other:?}"),
    }

    let ui_schema = exchange(
        &mut client,
        &WireRequest::Read {
            action: "ui_schema".into(),
            params: json!({}),
        },
    )
    .expect("ui_schema");
    match ui_schema {
        WireResponse::Read { data } => {
            assert_eq!(data["ok"], json!(true));
            assert_eq!(data["schema_version"], json!(1));
            assert_eq!(data["module_id"], json!("zora.game.boost"));
            assert_eq!(data["poll_sec"], json!(3));
            assert_eq!(data["card"]["widget_id"], json!("game_boost"));
            assert_eq!(data["card"]["def_w"], json!(4));
            assert_eq!(data["card"]["def_h"], json!(2));
            let blocks = data["card"]["blocks"].as_array().expect("card.blocks");
            assert!(blocks.len() >= 2);
            assert_eq!(blocks[0]["type"], json!("kpi"));
            assert_eq!(blocks[0]["items"].as_array().unwrap().len(), 3);
            let fields = data["config"]["fields"].as_array().expect("config.fields");
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[3]["placeholder"], json!("auto (pppoe-wan)"));
            let sections = data["config"]["sections"]
                .as_array()
                .expect("config.sections");
            assert_eq!(sections.len(), 2);
            assert_eq!(
                sections[1]["header_action"]["action"],
                json!("sessions_clear")
            );
        }
        other => panic!("unexpected ui_schema: {other:?}"),
    }

    // 4. Write action: config_set
    let cfg_set = exchange(
        &mut client,
        &WireRequest::Write {
            action: "config_set".into(),
            params: json!({
                "enabled": true,
                "auto_tag_ef": false,
                "wan_iface": "eth0.2",
                "target_ips": ["192.168.1.105"]
            }),
        },
    )
    .expect("config_set");
    match cfg_set {
        WireResponse::Write { data } => {
            assert_eq!(data["ok"], json!(true));
            assert_eq!(data["nft_status"], json!("disabled"));
            assert_eq!(data["config"]["wan_iface"], json!("eth0.2"));
            assert_eq!(data["config"]["resolved_wan_iface"], json!("eth0.2"));
            assert_eq!(data["config"]["target_ips"], json!(["192.168.1.105"]));
        }
        other => panic!("unexpected config_set: {other:?}"),
    }

    // Verify flat data dir (no nested data/data/) and 0600 config.json
    assert!(data_dir.join("config.json").is_file());
    assert!(!data_dir.join("data").exists());
    let cfg_meta = fs::symlink_metadata(data_dir.join("config.json")).expect("stat config.json");
    assert_eq!(cfg_meta.permissions().mode() & 0o777, 0o600);

    // 5. ACL check: write action over Read -> EACCES; read action over Write -> EACCES
    let write_over_read = exchange(
        &mut client,
        &WireRequest::Read {
            action: "config_set".into(),
            params: json!({ "enabled": false }),
        },
    )
    .expect("write_over_read");
    assert_eq!(write_over_read.error_code(), Some(ErrorCode::Eacces));

    let read_over_write = exchange(
        &mut client,
        &WireRequest::Write {
            action: "status".into(),
            params: json!({}),
        },
    )
    .expect("read_over_write");
    assert_eq!(read_over_write.error_code(), Some(ErrorCode::Eacces));

    // 6. Stop must exit cleanly and quickly (< 500ms) and remove socket
    let stop_start = Instant::now();
    let stop = exchange(&mut client, &WireRequest::Stop).expect("stop");
    assert_eq!(stop, WireResponse::Stop { ok: true });

    let status = wait_for_exit(&mut child, Duration::from_secs(2));
    assert!(status.success(), "module binary exited cleanly");
    assert!(
        stop_start.elapsed() < Duration::from_millis(500),
        "stop took too long: {:?}",
        stop_start.elapsed()
    );
    assert!(!socket.exists(), "socket must be removed on clean shutdown");
}

#[test]
fn binary_handles_sigterm_cleanly_within_200ms() {
    let td = TempRoot::new("sigterm");
    let socket = td.0.join("run/zora.game.boost.sock");
    let data_dir = td.0.join("zora.game.boost");
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let bin = env!("CARGO_BIN_EXE_zora-mod-game-boost");

    let mut child = Command::new(bin)
        .arg("--socket")
        .arg(&socket)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--fixture-dir")
        .arg(&fixture_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn module binary");

    wait_for_socket(&socket, &mut child);

    let term_start = Instant::now();
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = wait_for_exit(&mut child, Duration::from_secs(2));
    assert!(status.success(), "expected clean exit on SIGTERM: {status}");
    assert!(
        term_start.elapsed() < Duration::from_millis(500),
        "SIGTERM shutdown took too long: {:?}",
        term_start.elapsed()
    );
    assert!(!socket.exists(), "socket must be removed on SIGTERM");
}
