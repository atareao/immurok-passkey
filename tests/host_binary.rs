//! Launches the real binary in native host mode and checks that stdout carries
//! only frames while diagnostics go to stderr.

use std::io::Write as _;
use std::process::{Command, Stdio};

use immurok_passkey::ipc::{read_frame, write_frame};

#[test]
fn binary_host_mode_writes_frames_to_stdout_only() {
    let config_home = tempfile::tempdir().expect("tempdir");
    let data_home = tempfile::tempdir().expect("tempdir");

    let config_dir = config_home.path().join("immurok-passkey");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::write(
        config_dir.join("config.toml"),
        "allowed_rp_ids = [\"auth.example\"]\nrequire_uv_on_register = true\n",
    )
    .expect("write config");

    let payload = serde_json::to_vec(&serde_json::json!({
        "id": "bin-1",
        "action": "get",
        "origin": "https://auth.example",
        "rpId": "auth.example",
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": []
    }))
    .expect("json");

    let mut input = Vec::new();
    write_frame(&mut input, &payload).expect("frame");

    let mut child = Command::new(env!("CARGO_BIN_EXE_immurok-passkey"))
        // Tolerate the positional argument injected by the browser.
        .arg("chrome-extension://abcdefghijklmnop/")
        .env("XDG_CONFIG_HOME", config_home.path())
        .env("XDG_DATA_HOME", data_home.path())
        .env("RUST_LOG", "debug")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_PASSKEY_DATA_DIR")
        .env_remove("IMMUROK_SOCKET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host");

    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&input)
        .expect("write frame");

    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success(), "host must exit with code 0");

    let mut cursor = std::io::Cursor::new(output.stdout);
    let frame = read_frame(&mut cursor)
        .expect("read stdout frame")
        .expect("one response frame");
    assert!(
        read_frame(&mut cursor)
            .expect("read trailing frame")
            .is_none(),
        "stdout must contain exactly one frame"
    );

    let response: serde_json::Value = serde_json::from_slice(&frame).expect("response json");
    assert_eq!(response["id"], "bin-1");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "NOT_ALLOWED");

    assert!(
        !output.stderr.is_empty(),
        "debug logs must be written to stderr"
    );
}
