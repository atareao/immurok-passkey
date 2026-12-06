//! Native messaging bridge between a browser extension and the immurok BLE
//! fingerprint authenticator.
//!
//! The crate is split into small, independently testable pieces:
//!
//! - [`config`]: local policy (allowed RP IDs, origins, timeouts).
//! - [`crypto`]: PIN-derived at-rest encryption (Argon2id + age).
//! - [`error`]: typed errors and stable wire codes.
//! - [`ipc`]: native messaging framing and the daemon client.
//! - [`storage`]: the SQLite credential database.
//! - [`webauthn`]: DTOs, P-256 crypto, attestation, assertions and the
//!   registration/authentication use cases.
//!
//! stdout is reserved for the native messaging protocol; all diagnostics go to
//! stderr through [`tracing`].

pub mod cli;
pub mod config;
pub mod crypto;
pub mod error;
pub mod ipc;
pub mod storage;
pub mod webauthn;

pub use config::Config;
pub use error::Error;

use std::io::{Read, Write};

use tracing::{debug, warn};

use crate::ipc::immurok::DaemonClient;
use crate::ipc::native_msg::{MAX_MESSAGE_LEN, read_frame, write_frame};
use crate::storage::sqlite::CredentialStore;
use crate::webauthn::flow::{self, Verifier};
use crate::webauthn::types::{NativeRequest, NativeResponse, parse_request};

/// Runs the native messaging host loop until stdin reaches EOF.
///
/// The credentials database is opened once at start-up. If it cannot be
/// opened, the host keeps serving frames and answers every valid request that
/// needs storage with `STORAGE_ERROR` instead of aborting (`cancel` is a
/// storage-independent no-op and still succeeds).
///
/// An encrypted (schema v2) database is opened *locked*: each frame that needs
/// the master key carries its own `pin`, and [`flow::handle`] derives a fresh
/// `PinSession` with [`CredentialStore::unlock`] for that request only. The key
/// is never cached on the store between frames. A cleartext (v1) database keeps
/// working without a PIN, preserving the Phase 1 bridge.
///
/// `caller` is the positional argument injected by the browser (Chrome origin
/// or Firefox extension ID); it is only enforced when `allowed_extension_origins`
/// is not empty.
///
/// # Errors
///
/// Returns an error only for unrecoverable I/O failures on stdout. Framing and
/// JSON problems are reported to the browser as `INVALID_REQUEST` frames.
pub fn run_host(config: &Config, caller: Option<&str>) -> Result<(), Error> {
    let mut store = match CredentialStore::open_default() {
        Ok(store) => Some(store),
        Err(err) => {
            warn!(error = %err, "cannot open credentials database; serving STORAGE_ERROR");
            None
        }
    };
    let verifier = DaemonClient::from_config(config);

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    run_host_with_deps(
        config,
        caller,
        store.as_mut(),
        &verifier,
        stdin.lock(),
        stdout.lock(),
    )
}

/// Convenience wrapper over [`run_host_with_deps`] without a database.
///
/// Valid requests are answered with `STORAGE_ERROR`. This keeps the historical
/// stream-injection signature available for framing tests.
///
/// # Errors
///
/// Returns an error only when writing a response frame fails.
pub fn run_host_with<R: Read, W: Write>(
    config: &Config,
    caller: Option<&str>,
    input: R,
    output: W,
) -> Result<(), Error> {
    let verifier = DaemonClient::from_config(config);
    run_host_with_deps(config, caller, None, &verifier, input, output)
}

/// Host loop with injected dependencies.
///
/// # Errors
///
/// Returns an error only when writing a response frame fails.
pub fn run_host_with_deps<R: Read, W: Write>(
    config: &Config,
    caller: Option<&str>,
    mut store: Option<&mut CredentialStore>,
    verifier: &dyn Verifier,
    mut input: R,
    mut output: W,
) -> Result<(), Error> {
    loop {
        let frame = match read_frame(&mut input) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                debug!("stdin reached EOF, host exiting");
                return Ok(());
            }
            Err(err) => {
                warn!(error = %err, "invalid native message frame");
                let response = NativeResponse::error(None, &err);
                let body = serde_json::to_vec(&response)
                    .map_err(|e| Error::HostInternal(format!("serialize response: {e}")))?;
                write_frame(&mut output, &body)?;
                // An empty frame leaves the stream aligned, so keep serving.
                if matches!(
                    &err,
                    Error::InvalidRequest(message)
                        if message.starts_with("empty native message frame")
                ) {
                    continue;
                }
                return Ok(());
            }
        };

        let (id, parsed) = parse_request(&frame);
        let response = match config.validate_extension_origin(caller) {
            Err(err) => NativeResponse::error(id, &err),
            Ok(()) => match parsed {
                Ok(request) => {
                    debug!(action = request.action_name(), "request accepted");
                    match (request, store.as_deref_mut()) {
                        // `cancel` is storage-independent: acknowledge it even
                        // when no database could be opened.
                        (NativeRequest::Cancel { id }, _) => NativeResponse::acknowledged(id),
                        (request, Some(store)) => flow::handle(config, store, verifier, request),
                        (request, None) => NativeResponse::error(
                            Some(request.id().to_owned()),
                            &Error::StorageError(
                                "credentials database is not available".to_owned(),
                            ),
                        ),
                    }
                }
                Err(err) => NativeResponse::error(id, &err),
            },
        };

        let body = serde_json::to_vec(&response)
            .map_err(|err| Error::HostInternal(format!("serialize response: {err}")))?;
        debug_assert!(body.len() <= MAX_MESSAGE_LEN as usize);
        write_frame(&mut output, &body)?;
    }
}
