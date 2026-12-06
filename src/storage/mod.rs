//! Local credential persistence.

pub mod sqlite;

pub use sqlite::{
    CredentialStore, CredentialSummary, DiscoverableEntry, MigrationReport, MigrationStatus,
    NewCredential, PinSession, Revocation, StoredCredential, UniqueCredential, UnlockSession,
    default_db_path, resolve_db_path,
};
