//! CLI subcommands executed as a subprocess against a temporary sandbox.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use immurok_passkey::storage::sqlite::{CredentialStore, NewCredential};
use serde_json::{Value, json};
use tempfile::TempDir;

const HOST_NAME: &str = "es.atareao.immurok.passkey";
const CHROME_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Sandbox {
    home: TempDir,
    config: TempDir,
    data: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().expect("home"),
            config: tempfile::tempdir().expect("config"),
            data: tempfile::tempdir().expect("data"),
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_immurok-passkey"));
        command
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.config.path())
            .env("XDG_DATA_HOME", self.data.path())
            .env_remove("IMMUROK_PASSKEY_CONFIG")
            .env_remove("IMMUROK_PASSKEY_DATA_DIR")
            .env_remove("IMMUROK_SOCKET");
        command
    }

    fn chromium_manifest_in(&self, browser: &str) -> PathBuf {
        self.config
            .path()
            .join(browser)
            .join("NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json"))
    }

    fn chromium_manifest(&self) -> PathBuf {
        self.chromium_manifest_in("chromium")
    }

    fn brave_manifest(&self) -> PathBuf {
        self.chromium_manifest_in("BraveSoftware/Brave-Browser")
    }

    fn brave_origin_manifest(&self) -> PathBuf {
        self.chromium_manifest_in("BraveSoftware/Brave-Origin")
    }

    fn firefox_manifest(&self) -> PathBuf {
        self.home
            .path()
            .join(".mozilla")
            .join("native-messaging-hosts")
            .join(format!("{HOST_NAME}.json"))
    }

    fn db_path(&self) -> PathBuf {
        self.data
            .path()
            .join("immurok-passkey")
            .join("credentials.db")
    }

    fn seed(&self, credentials: &[NewCredential]) {
        let store = CredentialStore::open(&self.db_path()).expect("open store");
        for credential in credentials {
            store.insert(credential.clone()).expect("insert");
        }
    }
}

fn run(command: &mut Command) -> Output {
    command.output().expect("run binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn new_credential(id: &[u8], user: &str) -> NewCredential {
    NewCredential {
        credential_id: id.to_vec(),
        rp_id: "auth.example".to_owned(),
        rp_name: "Example".to_owned(),
        user_id: user.as_bytes().to_vec(),
        user_name: user.to_owned(),
        private_key_der: vec![0x30, 0x01, 0x02],
        discoverable: false,
        user_display_name: String::new(),
    }
}

#[test]
fn install_writes_both_manifests_and_is_idempotent() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config.path().join("chromium")).expect("chromium root");
    std::fs::create_dir_all(sandbox.config.path().join("BraveSoftware/Brave-Browser"))
        .expect("brave root");
    std::fs::create_dir_all(sandbox.config.path().join("BraveSoftware/Brave-Origin"))
        .expect("brave origin root");
    std::fs::create_dir_all(sandbox.home.path().join(".mozilla")).expect("firefox root");

    let first = run(sandbox
        .command()
        .args(["install", "--extension-id", CHROME_ID]));
    assert!(first.status.success(), "stderr: {}", stderr(&first));

    let chromium_bytes = std::fs::read(sandbox.chromium_manifest()).expect("chromium manifest");
    let chromium: Value = serde_json::from_slice(&chromium_bytes).expect("chromium json");
    assert_eq!(chromium["name"], HOST_NAME);
    assert_eq!(chromium["type"], "stdio");
    assert_eq!(
        chromium["allowed_origins"],
        json!([format!("chrome-extension://{CHROME_ID}/")])
    );
    let host_path = chromium["path"].as_str().expect("path").to_owned();
    assert!(Path::new(&host_path).is_absolute());
    assert!(
        Path::new(&host_path).exists(),
        "path points at the executable"
    );

    let firefox: Value = serde_json::from_slice(
        &std::fs::read(sandbox.firefox_manifest()).expect("firefox manifest"),
    )
    .expect("firefox json");
    assert_eq!(
        firefox["allowed_extensions"],
        json!(["immurok-passkey@atareao.es"])
    );

    // Brave Origin shares the Brave Browser manifest byte for byte.
    let brave = std::fs::read(sandbox.brave_manifest()).expect("brave manifest");
    let brave_origin =
        std::fs::read(sandbox.brave_origin_manifest()).expect("brave origin manifest");
    assert_eq!(brave_origin, brave, "Brave Origin mirrors Brave Browser");
    assert_eq!(brave_origin, chromium_bytes);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [
            sandbox.chromium_manifest(),
            sandbox.brave_origin_manifest(),
            sandbox.firefox_manifest(),
        ] {
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644, "{}", path.display());
        }
    }

    let second = run(sandbox
        .command()
        .args(["install", "--extension-id", CHROME_ID]));
    assert!(second.status.success());
    assert_eq!(
        std::fs::read(sandbox.chromium_manifest()).expect("reread"),
        chromium_bytes,
        "second run must not change the manifest"
    );
}

#[test]
fn install_rejects_an_invalid_chrome_extension_id() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config.path().join("chromium")).expect("chromium root");

    let output = run(sandbox
        .command()
        .args(["install", "--extension-id", "not-a-valid-id"]));
    assert!(!output.status.success());
    assert!(!sandbox.chromium_manifest().exists());
    assert!(!sandbox.firefox_manifest().exists());
}

#[test]
fn install_skips_absent_browsers_without_force() {
    let sandbox = Sandbox::new();

    let output = run(sandbox
        .command()
        .args(["install", "--extension-id", CHROME_ID]));
    assert!(output.status.success());
    assert!(stdout(&output).contains("skipped"));
    assert!(!sandbox.chromium_manifest().exists());
    assert!(!sandbox.firefox_manifest().exists());
}

#[test]
fn install_handles_brave_origin_without_brave_browser() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.config.path().join("BraveSoftware/Brave-Origin"))
        .expect("brave origin root");

    let output = run(sandbox
        .command()
        .args(["install", "--extension-id", CHROME_ID]));
    assert!(output.status.success(), "stderr: {}", stderr(&output));

    let manifest: Value = serde_json::from_slice(
        &std::fs::read(sandbox.brave_origin_manifest()).expect("brave origin manifest"),
    )
    .expect("brave origin json");
    assert_eq!(
        manifest["allowed_origins"],
        json!([format!("chrome-extension://{CHROME_ID}/")])
    );
    assert!(
        !sandbox.brave_manifest().exists(),
        "absent Brave Browser is skipped, not created"
    );
}

#[test]
fn install_force_creates_missing_browser_roots() {
    let sandbox = Sandbox::new();

    let output = run(sandbox
        .command()
        .args(["install", "--extension-id", CHROME_ID, "--force"]));
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(sandbox.chromium_manifest().exists());
    assert!(sandbox.brave_origin_manifest().exists());
    assert!(sandbox.firefox_manifest().exists());
}

#[test]
fn install_without_extension_id_configures_only_firefox() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.home.path().join(".mozilla")).expect("firefox root");

    let output = run(sandbox.command().arg("install"));
    assert!(output.status.success());
    assert!(stdout(&output).contains("only Firefox"));
    assert!(sandbox.firefox_manifest().exists());
    assert!(!sandbox.chromium_manifest().exists());
}

#[test]
fn list_and_revoke_operate_on_the_credentials_database() {
    let sandbox = Sandbox::new();
    sandbox.seed(&[new_credential(&[0xaa; 32], "alice")]);

    let listed = run(sandbox.command().arg("list"));
    assert!(listed.status.success(), "stderr: {}", stderr(&listed));
    let text = stdout(&listed);
    assert!(text.contains("auth.example"));
    assert!(text.contains("alice"));
    assert!(text.contains(&"aa".repeat(8)));
    assert!(text.contains("SIGN COUNT"));

    let revoked = run(sandbox.command().args(["revoke", "aa"]));
    assert!(revoked.status.success(), "stderr: {}", stderr(&revoked));
    assert!(stdout(&revoked).contains("revoked"));

    let empty = run(sandbox.command().arg("list"));
    assert!(empty.status.success());
    assert!(stdout(&empty).contains("no credentials stored"));
}

#[test]
fn revoke_reports_ambiguous_and_unknown_prefixes() {
    let sandbox = Sandbox::new();
    let mut first = [0u8; 32];
    first[0] = 0x11;
    first[1] = 0x22;
    let mut second = [0u8; 32];
    second[0] = 0x11;
    second[1] = 0x33;
    sandbox.seed(&[
        new_credential(&first, "alice"),
        new_credential(&second, "bob"),
    ]);

    let ambiguous = run(sandbox.command().args(["revoke", "11"]));
    assert!(!ambiguous.status.success());
    assert!(stderr(&ambiguous).contains("matches 2"));

    let unknown = run(sandbox.command().args(["revoke", "ff"]));
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("no credential matches"));
}
