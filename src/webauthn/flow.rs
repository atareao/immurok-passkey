//! WebAuthn use cases: registration and authentication.
//!
//! The flow is synchronous so it can be driven from the native host loop and
//! tested with plain in-memory stores and mock verifiers. The daemon client is
//! adapted through the [`Verifier`] trait, which owns a small current-thread
//! Tokio runtime for each biometric gate.

use tracing::{debug, warn};

use crate::config::Config;
use crate::error::Error;
use crate::ipc::immurok::{DaemonClient, Verification};
use crate::storage::sqlite::{
    CredentialStore, DiscoverableEntry, NewCredential, PinSession, StoredCredential,
    UniqueCredential,
};
use crate::webauthn::crypto::{COSE_ALG_ES256, CredentialKeypair, generate_credential_id};
use crate::webauthn::types::{
    CreateRequest, CredProperties, DiscoverableCredential, DiscoverableRequest, GetRequest,
    NativeRequest, NativeResponse, ResponseData, b64u_decode, b64u_encode,
};
use crate::webauthn::{assertion, attestation};

/// Maximum byte length accepted for `rp.name`, `user.name` and `user.displayName`.
pub const MAX_TEXT_BYTES: usize = 256;
/// Maximum decoded challenge length.
pub const MAX_CHALLENGE_BYTES: usize = 1024;
/// Maximum decoded `user.id` length.
pub const MAX_USER_ID_BYTES: usize = 64;

/// Abstraction over a fresh biometric verification.
pub trait Verifier {
    /// Performs one `FP:VERIFY` round trip.
    fn verify(&self) -> Verification;
}

impl Verifier for DaemonClient {
    fn verify(&self) -> Verification {
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime.block_on(DaemonClient::verify(self)),
            Err(err) => {
                warn!(error = %err, "cannot build runtime for daemon verification");
                Verification::Unavailable
            }
        }
    }
}

/// Handles one validated request and converts any error into a wire response.
#[must_use]
pub fn handle(
    config: &Config,
    store: &mut CredentialStore,
    verifier: &dyn Verifier,
    request: NativeRequest,
) -> NativeResponse {
    match request {
        NativeRequest::Create(request) => {
            let id = request.id.clone();
            match create(config, store, verifier, &request) {
                Ok(response) => response,
                Err(err) => NativeResponse::error(Some(id), &err),
            }
        }
        NativeRequest::Get(request) => {
            let id = request.id.clone();
            match get(config, store, verifier, &request) {
                Ok(response) => response,
                Err(err) => NativeResponse::error(Some(id), &err),
            }
        }
        NativeRequest::Discoverable(request) => {
            let id = request.id.clone();
            match discoverable(config, store, &request) {
                Ok(response) => response,
                Err(err) => NativeResponse::error(Some(id), &err),
            }
        }
        // The page abandoned the ceremony: acknowledge only, never touch storage.
        NativeRequest::Cancel { id } => NativeResponse::acknowledged(id),
    }
}

fn create(
    config: &Config,
    store: &mut CredentialStore,
    verifier: &dyn Verifier,
    request: &CreateRequest,
) -> Result<NativeResponse, Error> {
    let rp_id = request.rp.id.as_str();

    // Origin/RP policy is evaluated before payload shape so a disallowed caller
    // always gets ORIGIN_NOT_ALLOWED.
    config.validate_origin(&request.origin, rp_id)?;
    if rp_id.is_empty() {
        return Err(Error::InvalidRequest("rp.id must not be empty".to_owned()));
    }

    check_length("rp.name", &request.rp.name, MAX_TEXT_BYTES)?;
    check_length("user.name", &request.user.name, MAX_TEXT_BYTES)?;
    check_length(
        "user.displayName",
        &request.user.display_name,
        MAX_TEXT_BYTES,
    )?;

    validate_challenge(&request.challenge)?;
    let user_id = decode_user_id(&request.user.id)?;
    // A malformed `residentKey` is a client bug: refuse it before touching
    // storage or deriving a key, never silently downgrade to non-resident.
    let resident = wants_resident(request)?;

    // Excluded credentials must be checked before any user verification.
    for descriptor in &request.exclude_credentials {
        let credential_id = b64u_decode(&descriptor.id)?;
        if store.exists(rp_id, &credential_id)? {
            return Err(Error::InvalidState(format!(
                "a credential for rpId `{rp_id}` is already registered"
            )));
        }
    }

    // Per-request unlock: an encrypted store needs a valid PIN to persist the
    // key. A cleartext (v1) store ignores the PIN for backwards compatibility.
    let session = resolve_session(store, request.pin.as_deref())?;

    let user_verified =
        config.require_uv_on_register() || request.user_verification.as_deref() == Some("required");
    if user_verified {
        require_verification(verifier)?;
    }

    let credential_id = generate_credential_id();
    let keypair = CredentialKeypair::generate();
    let private_key_der = keypair.to_pkcs8_der()?;
    let cose_key = keypair.cose_key()?;

    // The signed `authData` is identical for resident and non-resident
    // credentials: residency is reported only through `credProps` below.
    let auth_data = attestation::build_auth_data(
        rp_id,
        &credential_id,
        &cose_key,
        attestation::REGISTER_SIGN_COUNT,
        user_verified,
    )?;
    let attestation_object = attestation::build_attestation_object(&auth_data)?;
    let client_data_json =
        attestation::build_client_data_json(&request.challenge, &request.origin)?;
    let public_key = keypair.to_public_key_spki_der()?;

    let new_credential = NewCredential {
        credential_id: credential_id.to_vec(),
        rp_id: rp_id.to_owned(),
        rp_name: request.rp.name.clone(),
        user_id,
        user_name: request.user.name.clone(),
        private_key_der,
        discoverable: resident,
        user_display_name: request.user.display_name.clone(),
    };
    match &session {
        Some(session) => store.insert_with(session, new_credential)?,
        None => store.insert(new_credential)?,
    }

    let response = ResponseData {
        client_data_json: Some(b64u_encode(client_data_json.as_bytes())),
        attestation_object: Some(b64u_encode(&attestation_object)),
        cred_props: Some(CredProperties { rk: resident }),
        authenticator_data: Some(b64u_encode(&auth_data)),
        public_key: Some(b64u_encode(&public_key)),
        public_key_algorithm: Some(COSE_ALG_ES256),
        ..ResponseData::default()
    };
    Ok(NativeResponse::created(
        request.id.clone(),
        &credential_id,
        response,
    ))
}

fn get(
    config: &Config,
    store: &mut CredentialStore,
    verifier: &dyn Verifier,
    request: &GetRequest,
) -> Result<NativeResponse, Error> {
    config.validate_origin(&request.origin, &request.rp_id)?;
    validate_challenge(&request.challenge)?;

    // Phase 2: an empty `allowCredentials` opens the usernameless path (unique
    // credential or picker). A non-empty list keeps the Phase 1 behaviour.
    if request.allow_credentials.is_empty() {
        return get_usernameless(store, verifier, request);
    }

    let allow = decode_descriptors(
        request
            .allow_credentials
            .iter()
            .map(|descriptor| descriptor.id.as_str()),
    )?;
    let session = resolve_session(store, request.pin.as_deref())?;
    let stored = match &session {
        Some(session) => store.find_with(session, &request.rp_id, Some(&allow))?,
        None => store.find(&request.rp_id, Some(&allow))?,
    }
    .ok_or_else(|| {
        Error::NotAllowed(format!("no credential stored for rpId `{}`", request.rp_id))
    })?;

    sign_assertion(store, verifier, request, &stored)
}

/// Handles `get` when `allowCredentials` is empty: either the user already
/// picked a credential (with a PIN) or the host has to decide what to do.
fn get_usernameless(
    store: &mut CredentialStore,
    verifier: &dyn Verifier,
    request: &GetRequest,
) -> Result<NativeResponse, Error> {
    let rp_id = request.rp_id.as_str();
    let session = resolve_session(store, request.pin.as_deref())?;

    // The extension resolved the picker: sign with exactly that credential.
    if let Some(encoded) = &request.credential_id {
        let credential_id = b64u_decode(encoded)?;
        let stored = match &session {
            Some(session) => store.find_discoverable_by_id_with(session, rp_id, &credential_id)?,
            None => store.find_discoverable_by_id(rp_id, &credential_id)?,
        }
        .ok_or_else(|| {
            Error::NotAllowed(format!(
                "no discoverable credential for rpId `{rp_id}` with the requested id"
            ))
        })?;
        debug!(
            rp_id = %rp_id,
            credential_id = %hex::encode(&stored.credential_id),
            "usernameless: signing the picked credential"
        );
        return sign_assertion(store, verifier, request, &stored);
    }

    // No selection yet. A single credential is unambiguous (Phase 1 compat);
    // several resident credentials require the extension to show its picker.
    let unique = match &session {
        Some(session) => store.find_unique_for_rp_with(session, rp_id)?,
        None => store.find_unique_for_rp(rp_id)?,
    };

    match unique {
        UniqueCredential::Only(stored) => {
            debug!(
                rp_id = %rp_id,
                credential_id = %hex::encode(&stored.credential_id),
                "empty allowCredentials: selecting the only credential"
            );
            sign_assertion(store, verifier, request, &stored)
        }
        UniqueCredential::None => {
            debug!(rp_id = %rp_id, "empty allowCredentials: no credential stored");
            Err(Error::NotAllowed(format!(
                "no credential stored for rpId `{rp_id}`"
            )))
        }
        UniqueCredential::Ambiguous => {
            // Phase 1 refused to guess. Only offer a picker when at least one
            // resident credential exists; otherwise keep the old NOT_ALLOWED.
            let resident = store.list_discoverable(rp_id)?;
            if resident.is_empty() {
                debug!(
                    rp_id = %rp_id,
                    "empty allowCredentials: multiple non-resident credentials, refusing to guess"
                );
                Err(Error::NotAllowed(format!(
                    "multiple credentials stored for rpId `{rp_id}`; refusing to guess"
                )))
            } else {
                debug!(
                    rp_id = %rp_id,
                    resident = resident.len(),
                    "empty allowCredentials: selection required"
                );
                Err(Error::SelectionRequired)
            }
        }
    }
}

/// Signs an assertion with the stored key and refreshes the counter.
///
/// The counter is bumped **after** the signature exists, so a signing failure
/// (bad DER, key mismatch) never burns a counter value and leaves no gap. The
/// response carries only public assertion material; the private key never
/// leaves this function.
fn sign_assertion(
    store: &mut CredentialStore,
    verifier: &dyn Verifier,
    request: &GetRequest,
    stored: &StoredCredential,
) -> Result<NativeResponse, Error> {
    // Authentication always requires a fresh biometric verification.
    require_verification(verifier)?;

    let expected = stored
        .sign_count
        .checked_add(1)
        .ok_or_else(|| Error::StorageError("sign_count is exhausted".to_owned()))?;
    let keypair = CredentialKeypair::from_pkcs8_der(&stored.private_key_der)?;
    let auth_data = assertion::build_auth_data(&request.rp_id, expected);
    let client_data_json = assertion::build_client_data_json(&request.challenge, &request.origin)?;
    let payload = assertion::signing_payload(&auth_data, client_data_json.as_bytes());
    let signature = keypair.sign_der(&payload)?;

    // Only a successful signature may consume a counter value.
    let sign_count = store.bump_sign_count(&stored.credential_id)?;
    if sign_count != expected {
        // A concurrent writer moved the counter while we were signing; the
        // signature we just produced is anchored to a stale counter.
        return Err(Error::StorageError(
            "sign_count changed while signing the assertion".to_owned(),
        ));
    }

    let response = ResponseData {
        client_data_json: Some(b64u_encode(client_data_json.as_bytes())),
        authenticator_data: Some(b64u_encode(&auth_data)),
        signature: Some(b64u_encode(&signature)),
        user_handle: Some(b64u_encode(&stored.user_id)),
        ..ResponseData::default()
    };
    Ok(NativeResponse::asserted(
        request.id.clone(),
        &stored.credential_id,
        response,
        sign_count,
    ))
}

/// Lists the resident credentials for a relying party.
///
/// On an encrypted store the PIN is validated before any metadata is read, so a
/// wrong PIN cannot be used to enumerate which users exist.
fn discoverable(
    config: &Config,
    store: &CredentialStore,
    request: &DiscoverableRequest,
) -> Result<NativeResponse, Error> {
    config.validate_origin(&request.origin, &request.rp_id)?;

    let _session = resolve_session(store, request.pin.as_deref())?;

    let credentials = store
        .list_discoverable(&request.rp_id)?
        .into_iter()
        .map(wire_discoverable)
        .collect::<Vec<_>>();
    let total_count = credentials.len();
    Ok(NativeResponse::discovered(
        request.id.clone(),
        credentials,
        total_count,
    ))
}

/// Converts a storage picker row into its wire form (metadata only).
fn wire_discoverable(entry: DiscoverableEntry) -> DiscoverableCredential {
    DiscoverableCredential {
        credential_id: b64u_encode(&entry.credential_id),
        rp_id: entry.rp_id,
        user_handle: b64u_encode(&entry.user_id),
        user_name: entry.user_name,
        user_display_name: entry.user_display_name,
        last_used_at: entry.last_used_at,
        created_at: entry.created_at,
    }
}

/// Schema version at which the database is encrypted at rest.
const ENCRYPTED_SCHEMA_VERSION: u32 = 2;

/// Resolves the per-request [`PinSession`] for the current frame.
///
/// A cleartext (v1) store returns `None` and needs no PIN (Phase 1 compat). An
/// encrypted (v2) store requires a valid PIN and derives the key fresh for this
/// request; nothing is cached between frames.
fn resolve_session(
    store: &CredentialStore,
    pin: Option<&str>,
) -> Result<Option<PinSession>, Error> {
    if store.migration_status()?.schema_version < ENCRYPTED_SCHEMA_VERSION {
        return Ok(None);
    }
    let pin = pin.ok_or(Error::InvalidPin)?;
    store.unlock(pin).map(Some)
}

/// Whether a registration asked for a resident (discoverable) credential.
///
/// `WebAuthn`'s `residentKey` is a closed set; `preferred` behaves like
/// `required` here because the native authenticator has no capacity limit. The
/// legacy `requireResidentKey` boolean is honoured only when `residentKey` is
/// absent. Any other value is a malformed request, never a silent `false`.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] for an unknown `residentKey` value.
fn wants_resident(request: &CreateRequest) -> Result<bool, Error> {
    match request.resident_key.as_deref() {
        Some("required" | "preferred") => Ok(true),
        Some("discouraged") => Ok(false),
        Some(other) => Err(Error::InvalidRequest(format!(
            "residentKey must be `required`, `preferred` or `discouraged` (got `{other}`)"
        ))),
        None => Ok(request.require_resident_key.unwrap_or(false)),
    }
}

fn require_verification(verifier: &dyn Verifier) -> Result<(), Error> {
    match verifier.verify() {
        Verification::Verified => Ok(()),
        Verification::Denied => Err(Error::UserVerificationFailed),
        Verification::Unavailable => Err(Error::DaemonUnavailable(
            "immurok daemon is not available".to_owned(),
        )),
        Verification::Timeout => Err(Error::VerifyTimeout),
    }
}

fn check_length(field: &str, value: &str, max: usize) -> Result<(), Error> {
    if value.len() > max {
        return Err(Error::InvalidRequest(format!(
            "{field} must be at most {max} bytes"
        )));
    }
    Ok(())
}

fn validate_challenge(challenge: &str) -> Result<(), Error> {
    let decoded = b64u_decode(challenge)?;
    if decoded.is_empty() {
        return Err(Error::InvalidRequest(
            "challenge must not be empty".to_owned(),
        ));
    }
    if decoded.len() > MAX_CHALLENGE_BYTES {
        return Err(Error::InvalidRequest(format!(
            "challenge must be at most {MAX_CHALLENGE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn decode_user_id(user_id: &str) -> Result<Vec<u8>, Error> {
    let decoded = b64u_decode(user_id)?;
    if decoded.is_empty() {
        return Err(Error::InvalidRequest(
            "user.id must not be empty".to_owned(),
        ));
    }
    if decoded.len() > MAX_USER_ID_BYTES {
        return Err(Error::InvalidRequest(format!(
            "user.id must be at most {MAX_USER_ID_BYTES} bytes"
        )));
    }
    Ok(decoded)
}

fn decode_descriptors<'a>(
    descriptors: impl Iterator<Item = &'a str>,
) -> Result<Vec<Vec<u8>>, Error> {
    descriptors.map(b64u_decode).collect()
}
