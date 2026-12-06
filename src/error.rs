//! Typed errors and the stable wire error codes shared with the browser extension.

use serde::Serialize;

/// Stable wire error codes.
///
/// These strings are part of the protocol with `extension/background.js`; the
/// extension decides whether to fall back to the platform authenticator based on
/// the code, never on the human readable message.
pub mod code {
    /// Invalid JSON, schema violation or truncated frame.
    pub const INVALID_REQUEST: &str = "INVALID_REQUEST";
    /// The `action` is not `create` nor `get`.
    pub const UNSUPPORTED_ACTION: &str = "UNSUPPORTED_ACTION";
    /// Origin or relying party not allowed by the local policy.
    pub const ORIGIN_NOT_ALLOWED: &str = "ORIGIN_NOT_ALLOWED";
    /// A credential that the RP asked to exclude already exists (no fallback).
    pub const INVALID_STATE: &str = "INVALID_STATE";
    /// No usable credential for the relying party.
    pub const NOT_ALLOWED: &str = "NOT_ALLOWED";
    /// Several resident credentials exist and the caller must pick one.
    pub const SELECTION_REQUIRED: &str = "SELECTION_REQUIRED";
    /// The supplied PIN is wrong or empty for an encrypted store.
    pub const INVALID_PIN: &str = "INVALID_PIN";
    /// The key material of the active unlock provider is not available.
    pub const UNLOCK_UNAVAILABLE: &str = "UNLOCK_UNAVAILABLE";
    /// Fresh biometric verification did not match.
    pub const USER_VERIFICATION_FAILED: &str = "USER_VERIFICATION_FAILED";
    /// The immurok daemon is missing, refused the peer or replied with an error.
    pub const DAEMON_UNAVAILABLE: &str = "DAEMON_UNAVAILABLE";
    /// The daemon accepted the connection but did not answer in time.
    pub const VERIFY_TIMEOUT: &str = "VERIFY_TIMEOUT";
    /// SQLite failure while reading or writing credentials.
    pub const STORAGE_ERROR: &str = "STORAGE_ERROR";
    /// Key generation, encoding or signature failure.
    pub const CRYPTO_ERROR: &str = "CRYPTO_ERROR";
    /// Any other unexpected internal failure.
    pub const HOST_INTERNAL: &str = "HOST_INTERNAL";
}

/// Errors produced by the native host.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid JSON, schema violation or truncated native message.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// The requested action is unknown.
    #[error("unsupported action: {0}")]
    UnsupportedAction(String),
    /// Origin or relying party rejected by policy.
    #[error("origin not allowed: {0}")]
    OriginNotAllowed(String),
    /// A credential that should not exist already does.
    #[error("invalid state: {0}")]
    InvalidState(String),
    /// No credential usable for this request.
    #[error("not allowed: {0}")]
    NotAllowed(String),
    /// Several resident credentials exist and the caller must pick one.
    #[error("selection required")]
    SelectionRequired,
    /// The supplied PIN is wrong or empty for an encrypted store.
    #[error("invalid PIN")]
    InvalidPin,
    /// The active unlock provider cannot supply its key (Secret Service down,
    /// TPM absent, sealed blob from another machine).
    #[error("unlock unavailable: {0}")]
    UnlockUnavailable(String),
    /// Decryption failed: wrong PIN/key or tampered ciphertext.
    #[error("decryption failed")]
    DecryptionFailed,
    /// Fresh user verification failed.
    #[error("user verification failed")]
    UserVerificationFailed,
    /// The daemon is absent or reported an error.
    #[error("daemon unavailable: {0}")]
    DaemonUnavailable(String),
    /// The daemon did not answer within the configured timeout.
    #[error("verification timed out")]
    VerifyTimeout,
    /// Persistence failure.
    #[error("storage error: {0}")]
    StorageError(String),
    /// The master key was rotated while a request held an older generation.
    #[error("rekey conflict: the store's key generation changed during the request")]
    EpochConflict,
    /// Cryptographic failure (hashing, key encoding, at-rest age/Argon2id).
    #[error("crypto error: {0}")]
    CryptoError(String),
    /// Unexpected internal failure.
    #[error("host internal error: {0}")]
    HostInternal(String),
    /// Invalid or unusable configuration.
    #[error("configuration error: {0}")]
    Config(String),
}

impl Error {
    /// Stable wire code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => code::INVALID_REQUEST,
            Self::UnsupportedAction(_) => code::UNSUPPORTED_ACTION,
            Self::OriginNotAllowed(_) => code::ORIGIN_NOT_ALLOWED,
            Self::InvalidState(_) => code::INVALID_STATE,
            Self::NotAllowed(_) => code::NOT_ALLOWED,
            Self::SelectionRequired => code::SELECTION_REQUIRED,
            Self::InvalidPin => code::INVALID_PIN,
            Self::UnlockUnavailable(_) => code::UNLOCK_UNAVAILABLE,
            Self::UserVerificationFailed => code::USER_VERIFICATION_FAILED,
            Self::DaemonUnavailable(_) => code::DAEMON_UNAVAILABLE,
            Self::VerifyTimeout => code::VERIFY_TIMEOUT,
            Self::StorageError(_) | Self::EpochConflict => code::STORAGE_ERROR,
            Self::CryptoError(_) | Self::DecryptionFailed => code::CRYPTO_ERROR,
            Self::HostInternal(_) | Self::Config(_) => code::HOST_INTERNAL,
        }
    }

    /// Whether the extension is expected to fall back to the platform
    /// authenticator. Only `INVALID_STATE` is deliberately fatal so the page
    /// cannot silently create a duplicate credential.
    #[must_use]
    pub fn fallback_allowed(&self) -> bool {
        !matches!(self, Self::InvalidState(_))
    }

    /// Stable, non-sensitive message safe to hand to the page.
    ///
    /// Never includes filesystem paths, daemon replies or other internal
    /// details; those stay in [`Display`](std::fmt::Display) for local logs.
    #[must_use]
    pub fn public_message(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid request",
            Self::UnsupportedAction(_) => "unsupported action",
            Self::OriginNotAllowed(_) => "origin not allowed",
            Self::InvalidState(_) => "invalid state",
            Self::NotAllowed(_) => "not allowed",
            Self::SelectionRequired => "selection required",
            Self::InvalidPin => "invalid PIN",
            Self::UnlockUnavailable(_) => "unlock unavailable",
            Self::DecryptionFailed => "decryption failed",
            Self::UserVerificationFailed => "user verification failed",
            Self::DaemonUnavailable(_) => "immurok daemon unavailable",
            Self::VerifyTimeout => "verification timed out",
            Self::StorageError(_) => "storage failure",
            Self::EpochConflict => {
                "rekey conflict: the master key was rotated during the request; retry"
            }
            Self::CryptoError(_) => "cryptographic failure",
            Self::HostInternal(_) | Self::Config(_) => "internal error",
        }
    }

    /// Structured payload carried in the `error` field of the response.
    #[must_use]
    pub fn payload(&self) -> ErrorPayload {
        ErrorPayload {
            code: self.code(),
            message: self.public_message().to_owned(),
        }
    }
}

/// Serialized `{ code, message }` object embedded in a failed response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorPayload {
    /// Stable wire code.
    pub code: &'static str,
    /// Human readable description, for diagnostics only.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_variant_to_a_stable_code() {
        let cases = [
            (Error::InvalidRequest("x".into()), code::INVALID_REQUEST),
            (
                Error::UnsupportedAction("deleteAll".into()),
                code::UNSUPPORTED_ACTION,
            ),
            (
                Error::OriginNotAllowed("evil".into()),
                code::ORIGIN_NOT_ALLOWED,
            ),
            (Error::InvalidState("dup".into()), code::INVALID_STATE),
            (Error::NotAllowed("none".into()), code::NOT_ALLOWED),
            (Error::SelectionRequired, code::SELECTION_REQUIRED),
            (Error::InvalidPin, code::INVALID_PIN),
            (
                Error::UnlockUnavailable("secret service down".into()),
                code::UNLOCK_UNAVAILABLE,
            ),
            (Error::DecryptionFailed, code::CRYPTO_ERROR),
            (
                Error::UserVerificationFailed,
                code::USER_VERIFICATION_FAILED,
            ),
            (
                Error::DaemonUnavailable("down".into()),
                code::DAEMON_UNAVAILABLE,
            ),
            (Error::VerifyTimeout, code::VERIFY_TIMEOUT),
            (Error::StorageError("disk".into()), code::STORAGE_ERROR),
            (Error::EpochConflict, code::STORAGE_ERROR),
            (Error::CryptoError("bad".into()), code::CRYPTO_ERROR),
            (Error::HostInternal("boom".into()), code::HOST_INTERNAL),
            (Error::Config("bad toml".into()), code::HOST_INTERNAL),
        ];

        for (err, expected) in cases {
            assert_eq!(err.code(), expected);
        }
    }

    #[test]
    fn epoch_conflict_is_a_storage_error_that_names_the_rekey() {
        let err = Error::EpochConflict;
        assert_eq!(err.code(), code::STORAGE_ERROR);
        let payload = err.payload();
        assert_eq!(payload.code, "STORAGE_ERROR");
        assert!(
            payload.message.starts_with("rekey conflict"),
            "the page is told this was a rekey race: {payload:?}"
        );
        assert!(err.to_string().starts_with("rekey conflict"));
        assert!(err.fallback_allowed(), "the page may still fall back");
    }

    #[test]
    fn only_invalid_state_disables_fallback() {
        assert!(!Error::InvalidState("dup".into()).fallback_allowed());
        assert!(Error::NotAllowed("none".into()).fallback_allowed());
        assert!(Error::UserVerificationFailed.fallback_allowed());
    }

    #[test]
    fn payload_serializes_as_code_and_message() {
        let payload = Error::OriginNotAllowed("evil.example".into()).payload();
        assert_eq!(payload.code, "ORIGIN_NOT_ALLOWED");
        assert_eq!(payload.message, "origin not allowed");

        let json = serde_json::to_value(&payload).expect("serialize payload");
        assert_eq!(json["code"], "ORIGIN_NOT_ALLOWED");
        assert_eq!(json["message"], "origin not allowed");
    }

    #[test]
    fn payload_hides_internal_details_from_the_page() {
        let err = Error::StorageError(
            "/home/alice/.local/share/immurok-passkey/credentials.db: disk I/O error".to_owned(),
        );
        let payload = err.payload();
        assert_eq!(payload.code, code::STORAGE_ERROR);
        assert_eq!(payload.message, "storage failure");
        assert!(!payload.message.contains("/home/alice"));
        assert!(!payload.message.contains("disk I/O"));

        // The detail is still available for local logs.
        assert!(err.to_string().contains("/home/alice"));
    }
}
