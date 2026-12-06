//! End-to-end run of the real binary in host mode against a mock daemon socket.

use std::io::{BufRead, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

use immurok_passkey::ipc::{read_frame, write_frame};
use serde_json::{Value, json};

#[test]
fn create_then_get_round_trip_with_a_mock_daemon() {
    let home = tempfile::tempdir().expect("home");
    let config_home = tempfile::tempdir().expect("config");
    let data_home = tempfile::tempdir().expect("data");
    let socket_dir = tempfile::tempdir().expect("socket dir");
    let socket = socket_dir.path().join("pam.sock");

    let listener = UnixListener::bind(&socket).expect("bind mock daemon");
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read request");
            requests.push(line);
            let mut writer = stream;
            writer.write_all(b"OK:MATCH\n").expect("write response");
            writer.flush().expect("flush");
        }
        requests
    });

    let config_dir = config_home.path().join("immurok-passkey");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "socket_path = \"{}\"\nallowed_rp_ids = [\"auth.example\"]\nrequire_uv_on_register = true\n",
            socket.display()
        ),
    )
    .expect("write config");

    let create = serde_json::to_vec(&json!({
        "id": "e2e-create",
        "action": "create",
        "origin": "https://auth.example",
        "rp": { "id": "auth.example", "name": "Example" },
        "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
        "challenge": "Y2hhbGxlbmdl",
        "excludeCredentials": [],
    }))
    .expect("create json");

    let mut child = Command::new(env!("CARGO_BIN_EXE_immurok-passkey"))
        .arg("chrome-extension://abcdefghijklmnop/")
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", config_home.path())
        .env("XDG_DATA_HOME", data_home.path())
        .env("RUST_LOG", "info")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_PASSKEY_DATA_DIR")
        .env_remove("IMMUROK_SOCKET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    write_frame(&mut stdin, &create).expect("create frame");
    let created = read_frame(&mut stdout)
        .expect("read create frame")
        .expect("create response");
    let created: Value = serde_json::from_slice(&created).expect("create json");
    assert_eq!(created["ok"], true, "create: {:?}", created["error"]);
    assert!(
        created["response"]["attestationObject"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    let credential_id = created["credentialId"]
        .as_str()
        .expect("credentialId")
        .to_owned();

    // The assertion names the credential that registration just persisted;
    // discoverable credentials are also supported via the picker path.
    let get = serde_json::to_vec(&json!({
        "id": "e2e-get",
        "action": "get",
        "origin": "https://auth.example",
        "rpId": "auth.example",
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": [{ "type": "public-key", "id": credential_id }],
    }))
    .expect("get json");
    write_frame(&mut stdin, &get).expect("get frame");
    drop(stdin);

    let asserted = read_frame(&mut stdout)
        .expect("read get frame")
        .expect("get response");
    let asserted: Value = serde_json::from_slice(&asserted).expect("get json");
    assert_eq!(asserted["ok"], true, "get: {:?}", asserted["error"]);
    assert!(
        asserted["response"]["signature"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );

    assert!(
        read_frame(&mut stdout)
            .expect("read trailing frame")
            .is_none(),
        "stdout contains only the two response frames"
    );

    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let requests = server.join().expect("daemon thread");
    assert_eq!(requests, vec!["FP:VERIFY\n".to_owned(); 2]);
}
