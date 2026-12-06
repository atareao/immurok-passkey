//! Where the store's 32-byte master key comes from.
//!
//! The on-disk blob format is identical for every provider; only the origin of
//! the key changes, so switching providers is a re-encryption, never a schema
//! change. The active provider is persisted in `storage_config` under the
//! `provider` key as `pin`, `keyring` or `tpm2`.

use std::fmt;
use std::str::FromStr;

use crate::error::Error;

/// Source of the master key that unlocks the credential store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnlockProvider {
    /// Argon2id of the user PIN with the store-wide salt (the Phase 2 default).
    Pin,
    /// Random 32 bytes custodied by the desktop Secret Service.
    Keyring,
    /// Random 32 bytes sealed to this machine's TPM.
    Tpm2,
}

impl UnlockProvider {
    /// Value persisted in `storage_config.provider`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pin => "pin",
            Self::Keyring => "keyring",
            Self::Tpm2 => "tpm2",
        }
    }
}

impl fmt::Display for UnlockProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UnlockProvider {
    type Err = Error;

    /// Parses the exact persisted form; there is no trimming or case folding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StorageError`] for any value outside
    /// `pin|keyring|tpm2`, so an unknown provider can never fall back to a
    /// different key source.
    fn from_str(value: &str) -> Result<Self, Error> {
        match value {
            "pin" => Ok(Self::Pin),
            "keyring" => Ok(Self::Keyring),
            "tpm2" => Ok(Self::Tpm2),
            other => Err(Error::StorageError(format!(
                "unknown unlock provider `{other}`"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_str_is_the_persisted_form() {
        assert_eq!(UnlockProvider::Pin.as_str(), "pin");
        assert_eq!(UnlockProvider::Keyring.as_str(), "keyring");
        assert_eq!(UnlockProvider::Tpm2.as_str(), "tpm2");
        assert_eq!(UnlockProvider::Tpm2.to_string(), "tpm2");
    }
}
