//! End-to-end coverage of the `pin` subcommands.
//!
//! The library functions are exercised against a real on-disk SQLite database
//! (migrate -> rotate -> idempotent migrate), and the binary is spawned for the
//! two behaviours that only exist in `main`: the PIN is rejected as an
//! argument (exit code 2) and `pin status` works through the environment.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use immurok_passkey::cli::pin;
use immurok_passkey::error::Error;
use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};

const RP: &str = "auth.example";
const PIN: &str = "1234";
const NEW_PIN: &str = "987654";

fn credential(id: u8, user: &str) -> NewCredential {
    NewCredential {
        credential_id: vec![id; 32],
        rp_id: RP.to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: vec![0x30, 0x82, 0x01, 0x20, 0xde, 0xad, id],
        discoverable: false,
        user_display_name: String::new(),
    }
}

/// Cleartext (v1) database with two credentials at `path`.
fn seed_v1(path: &Path) {
    let store = CredentialStore::open(path).expect("open v1");
    store
        .insert(credential(0xaa, "alice"))
        .expect("insert alice");
    store.insert(credential(0xbb, "bob")).expect("insert bob");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("utf8 output")
}

fn cleartext_rows(path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT count(*) FROM credentials WHERE private_key_der IS NOT NULL",
        [],
        |row| row.get(0),
    )
    .expect("count cleartext rows")
}

fn encrypted_rows(path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.query_row(
        "SELECT count(*) FROM credentials WHERE encrypted_blob IS NOT NULL",
        [],
        |row| row.get(0),
    )
    .expect("count encrypted rows")
}

/// Runs the binary with `args` and a sandboxed data directory.
fn run_binary(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_immurok-passkey"))
        .args(args)
        .env("IMMUROK_PASSKEY_DATA_DIR", data_dir)
        .env_remove("XDG_DATA_HOME")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_SOCKET")
        .stdin(Stdio::null())
        .output()
        .expect("run binary")
}

/// Runs the binary feeding `input` to its stdin.
fn run_binary_with_stdin(data_dir: &Path, args: &[&str], input: &str) -> Output {
    run_binary_with_stdin_env(data_dir, args, input, &[])
}

/// Runs the binary feeding `input` to its stdin and `env` to its environment.
fn run_binary_with_stdin_env(
    data_dir: &Path,
    args: &[&str],
    input: &str,
    env: &[(&str, &str)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_immurok-passkey"));
    command
        .args(args)
        .env("IMMUROK_PASSKEY_DATA_DIR", data_dir)
        .env_remove("XDG_DATA_HOME")
        .env_remove("IMMUROK_PASSKEY_CONFIG")
        .env_remove("IMMUROK_SOCKET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }

    let mut child = command.spawn().expect("spawn binary");

    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input.as_bytes())
        .expect("write PIN to stdin");

    child.wait_with_output().expect("wait for binary")
}

/// Every ciphertext on disk, ordered by credential id.
fn blobs(path: &Path) -> Vec<Vec<u8>> {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    let mut statement = conn
        .prepare(
            "SELECT encrypted_blob FROM credentials
              WHERE encrypted_blob IS NOT NULL
              ORDER BY credential_id",
        )
        .expect("prepare blob scan");
    statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .expect("query blobs")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect blobs")
}

#[test]
fn migrate_then_rotate_through_the_library_round_trips_to_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);
    assert_eq!(cleartext_rows(&path), 2, "the fixture starts in the clear");

    let mut store = CredentialStore::open(&path).expect("reopen v1");
    let mut out = Vec::new();
    pin::migrate(&mut store, PIN, &mut out).expect("migrate");
    assert!(
        text(&out).contains("migrated: 2"),
        "reports both rows: {:?}",
        text(&out)
    );
    drop(store);

    assert_eq!(
        cleartext_rows(&path),
        0,
        "no private_key_der survives on disk"
    );
    assert_eq!(encrypted_rows(&path), 2, "both rows are encrypted");

    let mut store = CredentialStore::open(&path).expect("reopen v2");
    let mut out = Vec::new();
    pin::rotate(&mut store, PIN, NEW_PIN, &mut out).expect("rotate");
    assert!(
        text(&out).contains("PIN rotated"),
        "reports the rotation: {:?}",
        text(&out)
    );

    store.unlock(NEW_PIN).expect("the new PIN opens the store");
    let err = store.unlock(PIN).expect_err("the old PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");

    let mut out = Vec::new();
    pin::migrate(&mut store, NEW_PIN, &mut out).expect("idempotent migrate");
    assert!(
        text(&out).contains("migrated: 0"),
        "re-running migrate rewrites nothing: {:?}",
        text(&out)
    );

    // The credentials survived the whole cycle and still decrypt.
    let store = CredentialStore::open_encrypted(&path, NEW_PIN).expect("open with the new PIN");
    assert_eq!(
        store.list().expect("list").len(),
        2,
        "both credentials remain"
    );
    assert_eq!(
        store
            .find(RP, Some(&[vec![0xaa; 32]]))
            .expect("find alice")
            .expect("some")
            .private_key_der,
        credential(0xaa, "alice").private_key_der,
        "the key decrypts under the new PIN"
    );
}

#[test]
fn passing_the_pin_as_an_argument_is_a_usage_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = run_binary(dir.path(), &["pin", "migrate", "--pin", PIN]);

    assert_eq!(
        output.status.code(),
        Some(2),
        "clap-style usage error, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("stdin") || stderr.contains("argument"),
        "explains that the PIN does not travel through argv: {stderr:?}"
    );
    assert!(
        !stderr.contains(PIN),
        "the rejected PIN is not echoed: {stderr:?}"
    );
}

#[test]
fn help_for_the_pin_subcommand_advertises_no_pin_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    for args in [&["pin", "--help"][..], &["pin", "migrate", "--help"][..]] {
        let output = run_binary(dir.path(), args);
        assert_eq!(output.status.code(), Some(0), "help exits 0: {:?}", args);
        let help = text(&output.stdout);
        assert!(
            !help.contains("--pin"),
            "the PIN must never be an option: {help:?}"
        );
        assert!(help.contains("stdin"), "help points at stdin: {help:?}");
    }
}

#[test]
fn pin_status_reports_the_schema_through_the_environment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let output = run_binary(dir.path(), &["pin", "status"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "status succeeds on a readable store, stderr: {:?}",
        text(&output.stderr)
    );
    let stdout = text(&output.stdout);
    assert!(stdout.contains("schema v1"), "reports v1: {stdout:?}");
    assert!(
        stdout.contains("not encrypted"),
        "reports the cleartext store: {stdout:?}"
    );

    // Migrate through the real binary, feeding the PIN on stdin.
    let migrated = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "1234\n");
    assert_eq!(
        migrated.status.code(),
        Some(0),
        "migrate succeeds, stderr: {:?}",
        text(&migrated.stderr)
    );
    let stdout = text(&migrated.stdout);
    assert!(
        stdout.contains("migrated: 2"),
        "reports the migration: {stdout:?}"
    );
    assert!(
        !stdout.contains("1234") && !text(&migrated.stderr).contains("1234"),
        "the PIN never reaches stdout nor stderr"
    );

    let output = run_binary(dir.path(), &["pin", "status"]);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("schema v3"), "reports v3: {stdout:?}");
    assert!(
        stdout.contains("encrypted"),
        "reports the encrypted store: {stdout:?}"
    );
    assert_eq!(
        cleartext_rows(&path),
        0,
        "the key left the cleartext column"
    );
}

#[test]
fn rotate_reads_two_lines_from_stdin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("credentials.db");
    seed_v1(&path);

    let migrated = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "1234\n");
    assert_eq!(
        migrated.status.code(),
        Some(0),
        "migrate succeeds, stderr: {:?}",
        text(&migrated.stderr)
    );

    let rotated = run_binary_with_stdin(dir.path(), &["pin", "rotate"], "1234\n987654\n");
    assert_eq!(
        rotated.status.code(),
        Some(0),
        "rotate succeeds, stderr: {:?}",
        text(&rotated.stderr)
    );
    let stdout = text(&rotated.stdout);
    assert!(
        stdout.contains("PIN rotated"),
        "reports the rotation: {stdout:?}"
    );
    assert!(
        !stdout.contains("1234") && !text(&rotated.stderr).contains("1234"),
        "neither PIN reaches stdout nor stderr"
    );

    CredentialStore::open_encrypted(&path, NEW_PIN).expect("the new PIN opens the store");
    let err = CredentialStore::open_encrypted(&path, PIN).expect_err("the old PIN must fail");
    assert!(matches!(err, Error::InvalidPin), "got {err:?}");
}

#[test]
fn pin_status_on_a_missing_store_reports_it_without_creating_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let expected = dir.path().join("credentials.db");

    let output = run_binary(dir.path(), &["pin", "status"]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a missing store is a failure, stderr: {:?}",
        text(&output.stderr)
    );
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("no credential store"),
        "explains the missing store: {stdout:?}"
    );
    assert!(
        stdout.contains(&expected.display().to_string()),
        "names the expected path: {stdout:?}"
    );
    assert!(
        !expected.exists(),
        "`pin status` must not create credentials.db"
    );
    assert_eq!(
        std::fs::read_dir(dir.path())
            .expect("read data dir")
            .count(),
        0,
        "`pin status` creates nothing at all"
    );
}

#[test]
fn a_short_pin_is_a_usage_error_and_leaves_the_store_byte_identical() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);
    let before = std::fs::read(&path).expect("read database");

    let output = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "abc\n");

    assert_eq!(
        output.status.code(),
        Some(2),
        "an out-of-range PIN is a usage error, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("PIN must be between"),
        "explains the accepted length: {stderr:?}"
    );
    assert!(!stderr.contains("abc"), "never echoes the PIN: {stderr:?}");
    assert_eq!(
        std::fs::read(&path).expect("read database"),
        before,
        "the database stays byte-identical"
    );
}

#[test]
fn a_wrong_pin_exits_one_and_keeps_the_error_on_stderr() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let migrated = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "1234\n");
    assert_eq!(
        migrated.status.code(),
        Some(0),
        "migrate succeeds, stderr: {:?}",
        text(&migrated.stderr)
    );
    let before = blobs(&path);

    let output = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "0000\n");

    assert_eq!(
        output.status.code(),
        Some(1),
        "a wrong PIN is a domain error, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("invalid PIN"),
        "reports the wrong PIN: {stderr:?}"
    );
    assert!(text(&output.stdout).is_empty(), "stdout stays clean");
    assert_eq!(blobs(&path), before, "the database is untouched");
}

#[test]
fn a_positional_pin_is_rejected_without_being_echoed() {
    let dir = tempfile::tempdir().expect("tempdir");

    for args in [
        &["pin", "migrate", "1234"][..],
        &["pin", "rotate", "1234"][..],
        &["pin", "migrate", "--pin=1234"][..],
        &["pin", "migrate", "--pin", "1234"][..],
    ] {
        let output = run_binary(dir.path(), args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "usage error for {args:?}, stderr: {:?}",
            text(&output.stderr)
        );
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("stdin"),
            "points at stdin for {args:?}: {stderr:?}"
        );
        assert!(
            !stderr.contains("1234"),
            "the rejected PIN is not echoed for {args:?}: {stderr:?}"
        );
        assert!(
            text(&output.stdout).is_empty(),
            "stdout stays clean for {args:?}"
        );
    }
}

#[test]
fn errors_are_printed_without_relying_on_tracing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let migrated = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "1234\n");
    assert_eq!(
        migrated.status.code(),
        Some(0),
        "migrate succeeds, stderr: {:?}",
        text(&migrated.stderr)
    );

    let output = run_binary_with_stdin_env(
        dir.path(),
        &["pin", "migrate"],
        "0000\n",
        &[("RUST_LOG", "off")],
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "a wrong PIN is a domain error, stderr: {:?}",
        text(&output.stderr)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("error:") && stderr.contains("invalid PIN"),
        "the error is printed independently of RUST_LOG: {stderr:?}"
    );
}

#[test]
fn migrate_is_idempotent_across_processes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("credentials.db");
    seed_v1(&path);

    let first = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "1234\n");
    assert_eq!(
        first.status.code(),
        Some(0),
        "first migration succeeds, stderr: {:?}",
        text(&first.stderr)
    );
    assert!(
        text(&first.stdout).contains("migrated: 2"),
        "reports both rows: {:?}",
        text(&first.stdout)
    );
    let after_first = blobs(&path);

    let second = run_binary_with_stdin(dir.path(), &["pin", "migrate"], "1234\n");
    assert_eq!(
        second.status.code(),
        Some(0),
        "second migration succeeds, stderr: {:?}",
        text(&second.stderr)
    );
    assert!(
        text(&second.stdout).contains("migrated: 0"),
        "a fresh process rewrites nothing: {:?}",
        text(&second.stdout)
    );
    assert_eq!(
        blobs(&path),
        after_first,
        "ciphertexts are byte-identical across processes"
    );
}
