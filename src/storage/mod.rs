//! Local credential persistence.

pub mod sqlite;

pub use sqlite::{
    CredentialStore, CredentialSummary, NewCredential, Revocation, StoredCredential,
    default_db_path, resolve_db_path,
};
