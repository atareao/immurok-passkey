//! `#[ignore]`d round trip against the real desktop Secret Service.
//!
//! These tests need a running D-Bus session with `org.freedesktop.secrets`
//! (gnome-keyring, KWallet with the Secret Service bridge, or KeePassXC):
//!
//! ```bash
//! # With an unlocked GNOME session:
//! cargo test --test keyring_secret_service -- --ignored --nocapture
//!
//! # Headless (CI box, SSH session), spawn a throwaway keyring:
//! eval "$(dbus-launch --sh-syntax)"
//! echo -n "" | gnome-keyring-daemon --unlock --components=secrets
//! cargo test --test keyring_secret_service -- --ignored --nocapture
//! ```
//!
//! They create a uniquely named entry and delete it afterwards, so they never
//! touch the real `master-key:<db>` entries.

use std::path::Path;

use immurok_passkey::crypto::keyring_provider::{
    KeyringProvider, SECRET_SERVICE, SecretServiceStore, keyring_account,
};
use immurok_passkey::crypto::{MASTER_KEY_LEN, MasterKey};
use immurok_passkey::error::Error;

/// An account nobody else uses: the derivation is per "path", and the path
/// carries the process id.
fn throwaway_account() -> String {
    let path = format!(
        "/tmp/immurok-passkey-keyring-test-{}/credentials.db",
        std::process::id()
    );
    keyring_account(Path::new(&path))
}

#[test]
#[ignore = "needs a running Secret Service (see the module docs)"]
fn the_secret_service_round_trips_a_master_key() {
    let provider = KeyringProvider::new(
        std::sync::Arc::new(SecretServiceStore::new()),
        throwaway_account(),
    );

    // Start from a clean slate even if a previous run aborted.
    provider.remove_key().expect("clean up first");

    assert!(
        matches!(
            provider.load().expect_err("no entry yet"),
            Error::UnlockUnavailable(_)
        ),
        "a missing entry is UNLOCK_UNAVAILABLE, not an empty key"
    );

    let key = MasterKey::new([0x5a; MASTER_KEY_LEN]);
    provider
        .store_key()
        .expect("the service accepts a new entry");
    let stored = provider.load().expect("read the entry back");
    assert_eq!(stored.as_bytes().len(), MASTER_KEY_LEN);
    assert_ne!(
        stored.as_bytes(),
        key.as_bytes(),
        "store_key generates fresh bytes instead of accepting ours"
    );

    provider.remove_key().expect("delete the entry");
    assert!(matches!(
        provider.load().expect_err("deleted"),
        Error::UnlockUnavailable(_)
    ));
    provider.remove_key().expect("delete is idempotent");
    assert_eq!(SECRET_SERVICE, "immurok-passkey");
}
