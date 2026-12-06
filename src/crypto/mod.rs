//! At-rest encryption primitives.
//!
//! A user PIN is stretched with Argon2id into a 32-byte master key, which is
//! used as an age X25519 identity to encrypt credentials before they reach
//! SQLite. The module is deliberately small and synchronous: it has no I/O and
//! no knowledge of the storage schema.

pub mod age_wrapper;

pub use age_wrapper::{
    AgeEncryptor, Argon2Params, BLOB_VERSION, EncryptedBlob, MASTER_KEY_LEN, MAX_PLAINTEXT_LEN,
    MasterKey, RotationSet, SALT_LEN, generate_salt,
};
