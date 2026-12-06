//! At-rest encryption primitives.
//!
//! A user PIN is stretched with Argon2id into a 32-byte master key, which is
//! used as an age X25519 identity to encrypt credentials before they reach
//! SQLite. The module is deliberately small and synchronous: it has no I/O and
//! no knowledge of the storage schema.

pub mod age_wrapper;
pub mod keyring_provider;
pub mod provider;
#[cfg(feature = "tpm2")]
pub mod tpm_provider;

pub use age_wrapper::{
    AgeEncryptor, Argon2Params, BLOB_VERSION, EncryptedBlob, MASTER_KEY_LEN, MAX_PLAINTEXT_LEN,
    MasterKey, RotationSet, SALT_LEN, generate_salt,
};
pub use keyring_provider::{
    KeyringProvider, SecretServiceStore, SecretStore, generate_master_key, keyring_account,
};
pub use provider::UnlockProvider;
#[cfg(feature = "tpm2")]
pub use tpm_provider::{TpmBackend, TpmProvider, TssBackend, tpm_blob_path};
