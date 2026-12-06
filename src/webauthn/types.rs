//! WebAuthn-related data transfer objects and the wire response shape.
//!
//! The JSON layout is shared with `extension/background.js` and `inject.js`;
//! field names are part of the protocol and intentionally spelled the WebAuthn
//! way (`rpId`, `allowCredentials`, `clientDataJSON`, …).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize};
use tracing::debug;

use crate::error::{Error, ErrorPayload};

/// How a secret field is rendered in `Debug` output.
const REDACTED: &str = "<redacted>";

/// Renders an optional secret as `None` / `Some("<redacted>")`.
///
/// Keeps the *presence* of the secret observable while hiding its value, so a
/// `Debug` line never carries a PIN.
fn redacted_secret<T>(secret: &Option<T>) -> Option<&'static str> {
    secret.as_ref().map(|_| REDACTED)
}

/// Decodes a strict base64url string without padding.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when the input contains padding,
/// whitespace or any character outside the base64url alphabet.
pub fn b64u_decode(input: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|err| Error::InvalidRequest(format!("invalid base64url value: {err}")))
}

/// Encodes bytes as base64url without padding.
#[must_use]
pub fn b64u_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Relying party entity sent on registration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RpEntity {
    /// RP identifier, matched against `allowed_rp_ids`.
    pub id: String,
    /// Human readable name.
    pub name: String,
}

/// User entity sent on registration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UserEntity {
    /// Base64url user handle (`WebAuthn` user.id), echoed back as `userHandle`.
    pub id: String,
    /// Account name.
    pub name: String,
    /// Display name.
    #[serde(rename = "displayName")]
    pub display_name: String,
}

fn default_credential_type() -> String {
    PUBLIC_KEY_CREDENTIAL_TYPE.to_owned()
}

/// The only credential type this bridge understands.
const PUBLIC_KEY_CREDENTIAL_TYPE: &str = "public-key";

/// A credential descriptor used by `allowCredentials` / `excludeCredentials`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CredentialDescriptor {
    /// Credential type; only `public-key` is meaningful.
    #[serde(rename = "type", default = "default_credential_type")]
    pub kind: String,
    /// Base64url credential identifier.
    pub id: String,
    /// Optional transports advertised by the browser.
    #[serde(default)]
    pub transports: Vec<String>,
}

/// Accepted wire shapes for one credential reference.
///
/// Full WebAuthn clients — including this project's extension — send descriptor
/// objects (`{ "type": "public-key", "id": … }`). The bare base64url string is
/// accepted as well, for robustness against simpler callers. Both normalize to
/// [`CredentialDescriptor`].
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum CredentialId {
    /// `"<base64url>"`
    Plain(String),
    /// `{ "type": "public-key", "id": "<base64url>", "transports": [...] }`
    Descriptor {
        #[serde(rename = "type", default = "default_credential_type")]
        kind: String,
        id: String,
        #[serde(default)]
        transports: Vec<String>,
    },
}

impl CredentialId {
    fn into_descriptor(self) -> Result<CredentialDescriptor, String> {
        match self {
            Self::Plain(id) => Ok(CredentialDescriptor {
                kind: default_credential_type(),
                id,
                transports: Vec::new(),
            }),
            Self::Descriptor {
                kind,
                id,
                transports,
            } if kind == PUBLIC_KEY_CREDENTIAL_TYPE => Ok(CredentialDescriptor {
                kind,
                id,
                transports,
            }),
            Self::Descriptor { kind, .. } => Err(format!(
                "unsupported credential type `{kind}`: only `{PUBLIC_KEY_CREDENTIAL_TYPE}` is accepted"
            )),
        }
    }
}

/// Deserializes a credential list accepting both wire shapes.
///
/// Object entries whose `type` is not `public-key` are rejected here, before
/// the flow ever sees the request (so the database is never touched).
fn deserialize_credential_ids<'de, D>(
    deserializer: D,
) -> Result<Vec<CredentialDescriptor>, D::Error>
where
    D: Deserializer<'de>,
{
    let entries = Vec::<CredentialId>::deserialize(deserializer)?;
    entries
        .into_iter()
        .map(|entry| entry.into_descriptor().map_err(serde::de::Error::custom))
        .collect()
}

/// A `create` request.
///
/// `Debug` is written by hand so the `pin` never reaches a log line.
#[derive(Clone, Deserialize)]
pub struct CreateRequest {
    /// Correlation identifier.
    pub id: String,
    /// Caller origin.
    pub origin: String,
    /// Relying party.
    pub rp: RpEntity,
    /// User account.
    pub user: UserEntity,
    /// Base64url challenge, echoed byte for byte.
    pub challenge: String,
    /// Credentials the RP wants to exclude.
    #[serde(
        default,
        rename = "excludeCredentials",
        deserialize_with = "deserialize_credential_ids"
    )]
    pub exclude_credentials: Vec<CredentialDescriptor>,
    /// Optional user-verification preference (`preferred`, `required`, …).
    #[serde(default, rename = "userVerification")]
    pub user_verification: Option<String>,
    /// `residentKey` from `PublicKeyCredentialCreationOptions`
    /// (`required` | `preferred` | `discouraged`).
    #[serde(default, rename = "residentKey")]
    pub resident_key: Option<String>,
    /// Legacy `requireResidentKey` boolean.
    #[serde(default, rename = "requireResidentKey")]
    pub require_resident_key: Option<bool>,
    /// PIN to unlock an encrypted store, when one is required.
    ///
    /// Kept as a plain `String`: it is redacted from `Debug`, never logged and
    /// dropped with the request, but its heap buffer is not wiped on drop. It is
    /// not wrapped in `Zeroizing` because that would force a custom
    /// `Deserialize` for a value whose lifetime is a single frame.
    #[serde(default)]
    pub pin: Option<String>,
}

impl std::fmt::Debug for CreateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateRequest")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("rp", &self.rp)
            .field("user", &self.user)
            .field("challenge", &self.challenge)
            .field("exclude_credentials", &self.exclude_credentials)
            .field("user_verification", &self.user_verification)
            .field("resident_key", &self.resident_key)
            .field("require_resident_key", &self.require_resident_key)
            .field("pin", &redacted_secret(&self.pin))
            .finish()
    }
}

/// A `get` request.
///
/// `Debug` is written by hand so the `pin` never reaches a log line.
#[derive(Clone, Deserialize)]
pub struct GetRequest {
    /// Correlation identifier.
    pub id: String,
    /// Caller origin.
    pub origin: String,
    /// Relying party identifier.
    #[serde(rename = "rpId")]
    pub rp_id: String,
    /// Base64url challenge, echoed byte for byte.
    pub challenge: String,
    /// Credentials the RP allows.
    #[serde(
        default,
        rename = "allowCredentials",
        deserialize_with = "deserialize_credential_ids"
    )]
    pub allow_credentials: Vec<CredentialDescriptor>,
    /// Optional user-verification preference.
    #[serde(default, rename = "userVerification")]
    pub user_verification: Option<String>,
    /// Credential the user picked for a usernameless assertion.
    ///
    /// Sent after the extension's picker resolves a selection; when present on
    /// an empty `allowCredentials`, the host signs with exactly this resident
    /// credential instead of guessing.
    #[serde(default, rename = "credentialId")]
    pub credential_id: Option<String>,
    /// PIN to unlock an encrypted store, when one is required.
    ///
    /// Redacted from `Debug`; see [`CreateRequest::pin`] for the
    /// `Zeroizing` trade-off.
    #[serde(default)]
    pub pin: Option<String>,
}

impl std::fmt::Debug for GetRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetRequest")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("rp_id", &self.rp_id)
            .field("challenge", &self.challenge)
            .field("allow_credentials", &self.allow_credentials)
            .field("user_verification", &self.user_verification)
            .field("credential_id", &self.credential_id)
            .field("pin", &redacted_secret(&self.pin))
            .finish()
    }
}

/// A `discoverable` request: list the resident credentials for a relying party.
///
/// `Debug` is written by hand so the `pin` never reaches a log line.
#[derive(Clone, Deserialize)]
pub struct DiscoverableRequest {
    /// Correlation identifier.
    pub id: String,
    /// Caller origin.
    pub origin: String,
    /// Relying party identifier.
    #[serde(rename = "rpId")]
    pub rp_id: String,
    /// PIN to unlock an encrypted store, when one is required.
    ///
    /// Redacted from `Debug`; see [`CreateRequest::pin`] for the
    /// `Zeroizing` trade-off.
    #[serde(default)]
    pub pin: Option<String>,
}

impl std::fmt::Debug for DiscoverableRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoverableRequest")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("rp_id", &self.rp_id)
            .field("pin", &redacted_secret(&self.pin))
            .finish()
    }
}

/// A validated request.
#[derive(Debug, Clone)]
pub enum NativeRequest {
    /// Registration.
    Create(CreateRequest),
    /// Authentication.
    Get(GetRequest),
    /// List resident credentials for a relying party.
    Discoverable(DiscoverableRequest),
    /// The page abandoned the ceremony; acknowledge and touch nothing.
    Cancel {
        /// Correlation identifier.
        id: String,
    },
}

impl NativeRequest {
    /// Correlation identifier of the request.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Create(request) => &request.id,
            Self::Get(request) => &request.id,
            Self::Discoverable(request) => &request.id,
            Self::Cancel { id } => id,
        }
    }

    /// Wire action name.
    #[must_use]
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::Create(_) => "create",
            Self::Get(_) => "get",
            Self::Discoverable(_) => "discoverable",
            Self::Cancel { .. } => "cancel",
        }
    }
}

/// Parses a native message payload into a validated request.
///
/// The returned `id` is best-effort: it is extracted before schema validation
/// so an error response can echo the caller identifier even when the rest of the
/// payload is invalid.
pub fn parse_request(bytes: &[u8]) -> (Option<String>, Result<NativeRequest, Error>) {
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(err) => {
            debug!(error = %err, "native request is not valid JSON");
            return (
                None,
                Err(Error::InvalidRequest(format!("invalid JSON: {err}"))),
            );
        }
    };

    let id = value
        .get("id")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    let action = match value.get("action").and_then(serde_json::Value::as_str) {
        Some(action) => action.to_owned(),
        None => {
            debug!(
                id = id.as_deref().unwrap_or("-"),
                "missing string field `action`"
            );
            return (
                id,
                Err(Error::InvalidRequest(
                    "missing string field `action`".to_owned(),
                )),
            );
        }
    };

    let parsed: Result<NativeRequest, Error> = match action.as_str() {
        "create" => serde_json::from_value::<CreateRequest>(value)
            .map(NativeRequest::Create)
            .map_err(|err| schema_error(&action, &err)),
        "get" => serde_json::from_value::<GetRequest>(value)
            .map(NativeRequest::Get)
            .map_err(|err| schema_error(&action, &err)),
        "discoverable" => serde_json::from_value::<DiscoverableRequest>(value)
            .map(NativeRequest::Discoverable)
            .map_err(|err| schema_error(&action, &err)),
        // `cancel` is a no-op acknowledgement: it only needs the correlation id.
        "cancel" => id
            .clone()
            .map(|id| NativeRequest::Cancel { id })
            .ok_or_else(|| Error::InvalidRequest("missing string field `id`".to_owned())),
        other => {
            debug!(action = %other, "unsupported native action");
            return (id, Err(Error::UnsupportedAction(other.to_owned())));
        }
    };

    match parsed {
        Ok(request) => (id, Ok(request)),
        Err(err) => {
            // The detail is logged locally only; the wire payload stays generic.
            debug!(action = %action, error = %err, "native request failed schema validation");
            (id, Err(err))
        }
    }
}

/// Wraps a `serde` schema failure into the wire-facing [`Error::InvalidRequest`].
fn schema_error(action: &str, err: &serde_json::Error) -> Error {
    Error::InvalidRequest(format!("invalid `{action}` request: {err}"))
}

/// Credential-property output echoed to the client (WebAuthn `credProps`).
///
/// This is the chosen way to report residency: `WebAuthn` defines no `RK` flag,
/// so the signed `authData` stays standards-clean and the client learns about
/// discoverability from `response.credProps.rk`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CredProperties {
    /// Whether the credential is resident (discoverable).
    pub rk: bool,
}

/// Response payload for a successful `create` or `get`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ResponseData {
    /// Base64url `clientDataJSON`.
    #[serde(rename = "clientDataJSON", skip_serializing_if = "Option::is_none")]
    pub client_data_json: Option<String>,
    /// Base64url `attestationObject` (registration only).
    #[serde(rename = "attestationObject", skip_serializing_if = "Option::is_none")]
    pub attestation_object: Option<String>,
    /// `credProps` extension output (registration only).
    ///
    /// The only residency signal on the wire; no RFU bit is ever set in the
    /// signed `authData`.
    #[serde(rename = "credProps", skip_serializing_if = "Option::is_none")]
    pub cred_props: Option<CredProperties>,
    /// Base64url authenticator data (assertion only).
    #[serde(rename = "authenticatorData", skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    /// Base64url DER signature (assertion only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Base64url user handle (assertion only).
    #[serde(rename = "userHandle", skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
    /// Base64url SPKI public key (registration only).
    #[serde(rename = "publicKey", skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// COSE algorithm identifier (registration only, `-7` for ES256).
    #[serde(rename = "publicKeyAlgorithm", skip_serializing_if = "Option::is_none")]
    pub public_key_algorithm: Option<i64>,
}

/// One resident credential as sent to the extension's picker.
///
/// Metadata only: it never carries key material, only the identifiers and
/// display fields the picker needs.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoverableCredential {
    /// Credential identifier, base64url.
    #[serde(rename = "credentialId")]
    pub credential_id: String,
    /// Relying party identifier.
    #[serde(rename = "rpId")]
    pub rp_id: String,
    /// User handle, base64url.
    #[serde(rename = "userHandle")]
    pub user_handle: String,
    /// Account name.
    #[serde(rename = "userName")]
    pub user_name: String,
    /// Human readable account name.
    #[serde(rename = "userDisplayName")]
    pub user_display_name: String,
    /// Last successful use, ISO-8601, when known.
    #[serde(rename = "lastUsedAt", skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// Creation time, ISO-8601.
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

/// Top-level response frame.
#[derive(Debug, Clone, Serialize)]
pub struct NativeResponse {
    /// Correlation identifier; `null` when the request could not be read.
    pub id: Option<String>,
    /// Success flag.
    pub ok: bool,
    /// Base64url credential identifier (success only).
    #[serde(rename = "credentialId", skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Base64url raw identifier (success only).
    #[serde(rename = "rawId", skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    /// Credential type (success only).
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// WebAuthn response data (success only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseData>,
    /// Flat assertion `authenticatorData` (Phase 2 `get` contract).
    #[serde(rename = "authenticatorData", skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    /// Flat assertion signature (Phase 2 `get` contract).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Flat assertion user handle (Phase 2 `get` contract).
    #[serde(rename = "userHandle", skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
    /// Signature counter after this assertion (Phase 2 `get` contract).
    #[serde(rename = "signCount", skip_serializing_if = "Option::is_none")]
    pub sign_count: Option<u32>,
    /// Resident credentials for the relying party (`discoverable` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Vec<DiscoverableCredential>>,
    /// Number of resident credentials (`discoverable` only).
    #[serde(rename = "totalCount", skip_serializing_if = "Option::is_none")]
    pub total_count: Option<usize>,
    /// Structured error (always present, `null` on success).
    pub error: Option<ErrorPayload>,
}

impl NativeResponse {
    /// Builds a failed response.
    #[must_use]
    pub fn error(id: Option<String>, err: &Error) -> Self {
        Self {
            id,
            ok: false,
            credential_id: None,
            raw_id: None,
            kind: None,
            response: None,
            authenticator_data: None,
            signature: None,
            user_handle: None,
            sign_count: None,
            credentials: None,
            total_count: None,
            error: Some(err.payload()),
        }
    }

    /// Builds a successful registration response.
    #[must_use]
    pub fn created(id: String, credential_id: &[u8], response: ResponseData) -> Self {
        let encoded = b64u_encode(credential_id);
        Self {
            id: Some(id),
            ok: true,
            credential_id: Some(encoded.clone()),
            raw_id: Some(encoded),
            kind: Some("public-key".to_owned()),
            response: Some(response),
            authenticator_data: None,
            signature: None,
            user_handle: None,
            sign_count: None,
            credentials: None,
            total_count: None,
            error: None,
        }
    }

    /// Builds a successful authentication response.
    ///
    /// The assertion is exposed both nested (`response`) as in Phase 1 and
    /// flattened at the top level as required by the Phase 2 usernameless
    /// contract. Only public assertion material is copied; key bytes never
    /// reach this type.
    #[must_use]
    pub fn asserted(
        id: String,
        credential_id: &[u8],
        response: ResponseData,
        sign_count: u32,
    ) -> Self {
        let mut native = Self::created(id, credential_id, response);
        if let Some(data) = &native.response {
            native.authenticator_data = data.authenticator_data.clone();
            native.signature = data.signature.clone();
            native.user_handle = data.user_handle.clone();
        }
        native.sign_count = Some(sign_count);
        native
    }

    /// Builds a successful `discoverable` listing response.
    #[must_use]
    pub fn discovered(
        id: String,
        credentials: Vec<DiscoverableCredential>,
        total_count: usize,
    ) -> Self {
        Self {
            id: Some(id),
            ok: true,
            credential_id: None,
            raw_id: None,
            kind: None,
            response: None,
            authenticator_data: None,
            signature: None,
            user_handle: None,
            sign_count: None,
            credentials: Some(credentials),
            total_count: Some(total_count),
            error: None,
        }
    }

    /// Builds a bare `{ ok: true }` acknowledgement for a no-op action.
    ///
    /// Carries no payload: used by `cancel`, which must not touch storage and
    /// whose only observable effect is the echoed correlation id.
    #[must_use]
    pub fn acknowledged(id: String) -> Self {
        Self {
            id: Some(id),
            ok: true,
            credential_id: None,
            raw_id: None,
            kind: None,
            response: None,
            authenticator_data: None,
            signature: None,
            user_handle: None,
            sign_count: None,
            credentials: None,
            total_count: None,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip_has_no_padding() {
        let bytes = [0xfb_u8; 32];
        let encoded = b64u_encode(&bytes);
        assert!(!encoded.contains('='));
        assert_eq!(encoded.len(), 43);
        assert_eq!(b64u_decode(&encoded).expect("decode"), bytes);
    }

    #[test]
    fn base64url_rejects_padding_and_invalid_alphabet() {
        assert!(b64u_decode("AAAA=").is_err());
        assert!(b64u_decode("a+b/").is_err());
        assert!(b64u_decode("not base64url!").is_err());
    }

    #[test]
    fn parses_create_request() {
        let payload = serde_json::json!({
            "id": "req-1",
            "action": "create",
            "origin": "https://auth.example",
            "rp": { "id": "auth.example", "name": "Example" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": "Y2hhbGxlbmdl",
            "excludeCredentials": [
                { "type": "public-key", "id": "Y3JlZA", "transports": ["usb"] }
            ]
        });
        let (id, parsed) = parse_request(payload.to_string().as_bytes());
        assert_eq!(id.as_deref(), Some("req-1"));
        let request = parsed.expect("valid create");
        assert_eq!(request.action_name(), "create");
        match request {
            NativeRequest::Create(create) => {
                assert_eq!(create.rp.id, "auth.example");
                assert_eq!(create.user.display_name, "Alice");
                assert_eq!(create.exclude_credentials.len(), 1);
                assert_eq!(create.exclude_credentials[0].id, "Y3JlZA");
            }
            NativeRequest::Get(_)
            | NativeRequest::Discoverable(_)
            | NativeRequest::Cancel { .. } => {
                panic!("expected create")
            }
        }
    }

    #[test]
    fn credential_descriptor_defaults_type_to_public_key() {
        let descriptor: CredentialDescriptor =
            serde_json::from_value(serde_json::json!({ "id": "Y3JlZA" })).expect("descriptor");
        assert_eq!(descriptor.kind, "public-key");
        assert!(descriptor.transports.is_empty());
    }

    #[test]
    fn credential_lists_accept_plain_base64url_strings() {
        let payload = serde_json::json!({
            "id": "req-7",
            "action": "get",
            "origin": "https://auth.example",
            "rpId": "auth.example",
            "challenge": "Y2hhbGxlbmdl",
            "allowCredentials": ["YWJjZA", "ZGVmZw"],
        });
        let (id, parsed) = parse_request(payload.to_string().as_bytes());
        assert_eq!(id.as_deref(), Some("req-7"));
        let NativeRequest::Get(get) = parsed.expect("valid get") else {
            panic!("expected get");
        };
        assert_eq!(get.allow_credentials.len(), 2);
        assert_eq!(get.allow_credentials[0].id, "YWJjZA");
        assert_eq!(get.allow_credentials[0].kind, "public-key");
        assert!(get.allow_credentials[0].transports.is_empty());
        assert_eq!(get.allow_credentials[1].id, "ZGVmZw");
    }

    #[test]
    fn credential_lists_accept_full_descriptor_objects() {
        let payload = serde_json::json!({
            "id": "req-8",
            "action": "create",
            "origin": "https://auth.example",
            "rp": { "id": "auth.example", "name": "Example" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": "Y2hhbGxlbmdl",
            "excludeCredentials": [
                { "type": "public-key", "id": "YWJjZA", "transports": ["usb", "nfc"] },
                { "type": "public-key", "id": "ZGVmZw" },
            ],
        });
        let (_, parsed) = parse_request(payload.to_string().as_bytes());
        let NativeRequest::Create(create) = parsed.expect("valid create") else {
            panic!("expected create");
        };
        assert_eq!(create.exclude_credentials.len(), 2);
        assert_eq!(create.exclude_credentials[0].transports, ["usb", "nfc"]);
        assert_eq!(create.exclude_credentials[1].id, "ZGVmZw");
        assert!(create.exclude_credentials[1].transports.is_empty());
    }

    #[test]
    fn credential_lists_accept_mixed_shapes() {
        let payload = serde_json::json!({
            "id": "req-9",
            "action": "get",
            "origin": "https://auth.example",
            "rpId": "auth.example",
            "challenge": "Y2hhbGxlbmdl",
            "allowCredentials": [
                "YWJjZA",
                { "type": "public-key", "id": "ZGVmZw", "transports": ["internal"] },
            ],
        });
        let (_, parsed) = parse_request(payload.to_string().as_bytes());
        let NativeRequest::Get(get) = parsed.expect("valid get") else {
            panic!("expected get");
        };
        assert_eq!(get.allow_credentials.len(), 2);
        assert_eq!(get.allow_credentials[0].id, "YWJjZA");
        assert!(get.allow_credentials[0].transports.is_empty());
        assert_eq!(get.allow_credentials[1].id, "ZGVmZw");
        assert_eq!(get.allow_credentials[1].transports, ["internal"]);
    }

    #[test]
    fn credential_lists_normalize_objects_without_type_to_public_key() {
        let get_payload = serde_json::json!({
            "id": "req-11",
            "action": "get",
            "origin": "https://auth.example",
            "rpId": "auth.example",
            "challenge": "Y2hhbGxlbmdl",
            "allowCredentials": [{ "id": "YWJjZA" }],
        });
        let (_, parsed) = parse_request(get_payload.to_string().as_bytes());
        let NativeRequest::Get(get) = parsed.expect("valid get") else {
            panic!("expected get");
        };
        assert_eq!(get.allow_credentials.len(), 1);
        assert_eq!(get.allow_credentials[0].kind, "public-key");
        assert_eq!(get.allow_credentials[0].id, "YWJjZA");
        assert!(get.allow_credentials[0].transports.is_empty());

        let create_payload = serde_json::json!({
            "id": "req-12",
            "action": "create",
            "origin": "https://auth.example",
            "rp": { "id": "auth.example", "name": "Example" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
            "challenge": "Y2hhbGxlbmdl",
            "excludeCredentials": [{ "id": "ZGVmZw" }],
        });
        let (_, parsed) = parse_request(create_payload.to_string().as_bytes());
        let NativeRequest::Create(create) = parsed.expect("valid create") else {
            panic!("expected create");
        };
        assert_eq!(create.exclude_credentials.len(), 1);
        assert_eq!(create.exclude_credentials[0].kind, "public-key");
        assert_eq!(create.exclude_credentials[0].id, "ZGVmZw");
    }

    #[test]
    fn non_public_key_descriptor_type_is_rejected() {
        let payload = serde_json::json!({
            "id": "req-10",
            "action": "get",
            "origin": "https://auth.example",
            "rpId": "auth.example",
            "challenge": "Y2hhbGxlbmdl",
            "allowCredentials": [
                { "type": "password", "id": "YWJjZA" },
            ],
        });
        let (id, parsed) = parse_request(payload.to_string().as_bytes());
        assert_eq!(id.as_deref(), Some("req-10"));
        match parsed {
            Err(Error::InvalidRequest(message)) => {
                assert!(message.contains("public-key"), "unexpected: {message}");
            }
            other => panic!("expected INVALID_REQUEST, got {other:?}"),
        }
    }

    #[test]
    fn parses_get_request() {
        let payload = serde_json::json!({
            "id": "req-2",
            "action": "get",
            "origin": "https://auth.example",
            "rpId": "auth.example",
            "challenge": "Y2hhbGxlbmdl",
            "allowCredentials": []
        });
        let (id, parsed) = parse_request(payload.to_string().as_bytes());
        assert_eq!(id.as_deref(), Some("req-2"));
        let request = parsed.expect("valid get");
        match request {
            NativeRequest::Get(get) => assert_eq!(get.rp_id, "auth.example"),
            NativeRequest::Create(_)
            | NativeRequest::Discoverable(_)
            | NativeRequest::Cancel { .. } => {
                panic!("expected get")
            }
        }
    }

    #[test]
    fn malformed_json_reports_invalid_request_without_id() {
        let (id, parsed) = parse_request(b"{not json");
        assert_eq!(id, None);
        assert!(matches!(parsed, Err(Error::InvalidRequest(_))));
    }

    #[test]
    fn unknown_action_is_unsupported_and_echoes_id() {
        let payload = br#"{"id":"req-3","action":"deleteAll"}"#;
        let (id, parsed) = parse_request(payload);
        assert_eq!(id.as_deref(), Some("req-3"));
        assert!(matches!(parsed, Err(Error::UnsupportedAction(_))));
    }

    #[test]
    fn missing_action_is_invalid_request() {
        let payload = br#"{"id":"req-4"}"#;
        let (id, parsed) = parse_request(payload);
        assert_eq!(id.as_deref(), Some("req-4"));
        assert!(matches!(parsed, Err(Error::InvalidRequest(_))));
    }

    #[test]
    fn missing_required_field_is_invalid_and_echoes_id() {
        let payload = serde_json::json!({
            "id": "req-5",
            "action": "create",
            "origin": "https://auth.example",
            "rp": { "id": "auth.example", "name": "Example" },
            "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" }
        });
        let (id, parsed) = parse_request(payload.to_string().as_bytes());
        assert_eq!(id.as_deref(), Some("req-5"));
        assert!(matches!(parsed, Err(Error::InvalidRequest(_))));
    }

    #[test]
    fn error_response_has_code_and_ok_false() {
        let response = NativeResponse::error(
            Some("req-6".to_owned()),
            &Error::OriginNotAllowed("evil".to_owned()),
        );
        let json = serde_json::to_value(&response).expect("serialize");
        assert_eq!(json["id"], "req-6");
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "ORIGIN_NOT_ALLOWED");
        assert!(json.get("credentialId").is_none());
    }

    #[test]
    fn error_response_serializes_null_id() {
        let response = NativeResponse::error(None, &Error::InvalidRequest("bad".to_owned()));
        let json = serde_json::to_value(&response).expect("serialize");
        assert!(json["id"].is_null());
    }

    #[test]
    fn success_response_serializes_error_as_null() {
        let response = NativeResponse::created(
            "req-7".to_owned(),
            &[0u8; 32],
            ResponseData {
                client_data_json: Some("e30".to_owned()),
                ..ResponseData::default()
            },
        );
        let json = serde_json::to_value(&response).expect("serialize");
        assert_eq!(json["ok"], true);
        assert_eq!(json["type"], "public-key");
        assert!(json["error"].is_null());
        assert_eq!(json["credentialId"], json["rawId"]);
        assert_eq!(json["response"]["clientDataJSON"], "e30");
        assert!(json["response"].get("signature").is_none());
    }

    #[test]
    fn parses_cancel_as_a_noop_with_its_correlation_id() {
        let (id, parsed) = parse_request(br#"{"id":"req-c","action":"cancel"}"#);
        assert_eq!(id.as_deref(), Some("req-c"));
        let request = parsed.expect("valid cancel");
        assert_eq!(request.action_name(), "cancel");
        assert_eq!(request.id(), "req-c");
        assert!(matches!(request, NativeRequest::Cancel { .. }));
    }

    #[test]
    fn cancel_without_id_is_invalid_request() {
        let (id, parsed) = parse_request(br#"{"action":"cancel"}"#);
        assert_eq!(id, None);
        assert!(matches!(parsed, Err(Error::InvalidRequest(_))));
    }

    #[test]
    fn acknowledged_response_is_a_bare_ok_without_payload() {
        let response = NativeResponse::acknowledged("req-c".to_owned());
        let json = serde_json::to_value(&response).expect("serialize");
        assert_eq!(json["id"], "req-c");
        assert_eq!(json["ok"], true);
        assert!(json["error"].is_null());
        for absent in [
            "credentialId",
            "rawId",
            "response",
            "authenticatorData",
            "signature",
            "userHandle",
            "signCount",
            "credentials",
        ] {
            assert!(json.get(absent).is_none(), "`{absent}` must be absent");
        }
    }

    #[test]
    fn debug_redacts_the_pin_of_every_request() {
        const PIN: &str = "918273";

        let (_, create) = parse_request(
            serde_json::json!({
                "id": "req-create",
                "action": "create",
                "origin": "https://auth.example",
                "rp": { "id": "auth.example", "name": "Example" },
                "user": { "id": "dXNlcg", "name": "alice", "displayName": "Alice" },
                "challenge": "Y2hhbGxlbmdl",
                "pin": PIN,
            })
            .to_string()
            .as_bytes(),
        );
        let (_, get) = parse_request(
            serde_json::json!({
                "id": "req-get",
                "action": "get",
                "origin": "https://auth.example",
                "rpId": "auth.example",
                "challenge": "Y2hhbGxlbmdl",
                "allowCredentials": [],
                "pin": PIN,
            })
            .to_string()
            .as_bytes(),
        );
        let (_, discoverable) = parse_request(
            serde_json::json!({
                "id": "req-disc",
                "action": "discoverable",
                "origin": "https://auth.example",
                "rpId": "auth.example",
                "pin": PIN,
            })
            .to_string()
            .as_bytes(),
        );

        for (label, request) in [
            ("create", create.expect("create")),
            ("get", get.expect("get")),
            ("discoverable", discoverable.expect("discoverable")),
        ] {
            let rendered = format!("{request:?}");
            assert!(!rendered.contains(PIN), "{label} leaks the PIN: {rendered}");
            assert!(
                rendered.contains("<redacted>"),
                "{label} does not mark the PIN as redacted: {rendered}"
            );
            // Everything that is not a secret stays visible for diagnostics.
            assert!(rendered.contains("https://auth.example"));
            assert!(rendered.contains("auth.example"));
        }
    }

    #[test]
    fn debug_without_a_pin_does_not_claim_a_redaction() {
        let payload = serde_json::json!({
            "id": "req-nopin",
            "action": "discoverable",
            "origin": "https://auth.example",
            "rpId": "auth.example",
        });
        let (_, parsed) = parse_request(payload.to_string().as_bytes());
        let rendered = format!("{:?}", parsed.expect("discoverable"));
        assert!(rendered.contains("pin: None"), "unexpected: {rendered}");
        assert!(!rendered.contains("<redacted>"));
    }

    #[test]
    fn cred_props_serializes_only_when_present() {
        let without = serde_json::to_value(ResponseData::default()).expect("serialize");
        assert!(without.get("credProps").is_none());

        let with = serde_json::to_value(ResponseData {
            cred_props: Some(CredProperties { rk: true }),
            ..ResponseData::default()
        })
        .expect("serialize");
        assert_eq!(with["credProps"]["rk"], true);
    }
}
