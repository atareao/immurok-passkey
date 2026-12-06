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
use crate::storage::sqlite::{CredentialStore, NewCredential, UniqueCredential};
use crate::webauthn::crypto::{COSE_ALG_ES256, CredentialKeypair, generate_credential_id};
use crate::webauthn::types::{
    CreateRequest, GetRequest, NativeRequest, NativeResponse, ResponseData, b64u_decode,
    b64u_encode,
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

    // Excluded credentials must be checked before any user verification.
    for descriptor in &request.exclude_credentials {
        let credential_id = b64u_decode(&descriptor.id)?;
        if store.exists(rp_id, &credential_id)? {
            return Err(Error::InvalidState(format!(
                "a credential for rpId `{rp_id}` is already registered"
            )));
        }
    }

    let user_verified =
        config.require_uv_on_register() || request.user_verification.as_deref() == Some("required");
    if user_verified {
        require_verification(verifier)?;
    }

    let credential_id = generate_credential_id();
    let keypair = CredentialKeypair::generate();
    let private_key_der = keypair.to_pkcs8_der()?;
    let cose_key = keypair.cose_key()?;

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

    store.insert(NewCredential {
        credential_id: credential_id.to_vec(),
        rp_id: rp_id.to_owned(),
        rp_name: request.rp.name.clone(),
        user_id,
        user_name: request.user.name.clone(),
        private_key_der,
    })?;

    let response = ResponseData {
        client_data_json: Some(b64u_encode(client_data_json.as_bytes())),
        attestation_object: Some(b64u_encode(&attestation_object)),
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

    // D14: with no allow list the RP accepts a discoverable credential. Since
    // credentials are non-resident, selection is only safe when exactly one
    // credential exists for the rpId; otherwise the user would be guessed.
    let stored = if request.allow_credentials.is_empty() {
        let rp_id = request.rp_id.as_str();
        match store.find_unique_for_rp(rp_id)? {
            UniqueCredential::Only(credential) => {
                debug!(
                    rp_id = %rp_id,
                    credential_id = %hex::encode(&credential.credential_id),
                    "empty allowCredentials: selecting the only credential"
                );
                credential
            }
            UniqueCredential::None => {
                debug!(rp_id = %rp_id, "empty allowCredentials: no credential stored");
                return Err(Error::NotAllowed(format!(
                    "no credential stored for rpId `{rp_id}`"
                )));
            }
            UniqueCredential::Ambiguous => {
                debug!(
                    rp_id = %rp_id,
                    "empty allowCredentials: multiple credentials, refusing to guess"
                );
                return Err(Error::NotAllowed(format!(
                    "multiple credentials stored for rpId `{rp_id}`; refusing to guess"
                )));
            }
        }
    } else {
        let allow = decode_descriptors(
            request
                .allow_credentials
                .iter()
                .map(|descriptor| descriptor.id.as_str()),
        )?;
        store.find(&request.rp_id, Some(&allow))?.ok_or_else(|| {
            Error::NotAllowed(format!("no credential stored for rpId `{}`", request.rp_id))
        })?
    };

    // Authentication always requires a fresh biometric verification.
    require_verification(verifier)?;

    let sign_count = store.bump_sign_count(&stored.credential_id)?;
    let keypair = CredentialKeypair::from_pkcs8_der(&stored.private_key_der)?;
    let auth_data = assertion::build_auth_data(&request.rp_id, sign_count);
    let client_data_json = assertion::build_client_data_json(&request.challenge, &request.origin)?;
    let payload = assertion::signing_payload(&auth_data, client_data_json.as_bytes());
    let signature = keypair.sign_der(&payload)?;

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
    ))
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
