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
#[derive(Debug, Clone, Deserialize)]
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
}

/// A `get` request.
#[derive(Debug, Clone, Deserialize)]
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
}

/// A validated request.
#[derive(Debug, Clone)]
pub enum NativeRequest {
    /// Registration.
    Create(CreateRequest),
    /// Authentication.
    Get(GetRequest),
}

impl NativeRequest {
    /// Correlation identifier of the request.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Create(request) => &request.id,
            Self::Get(request) => &request.id,
        }
    }

    /// Wire action name.
    #[must_use]
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::Create(_) => "create",
            Self::Get(_) => "get",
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

    let parsed = match action.as_str() {
        "create" => serde_json::from_value::<CreateRequest>(value).map(NativeRequest::Create),
        "get" => serde_json::from_value::<GetRequest>(value).map(NativeRequest::Get),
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
            (
                id,
                Err(Error::InvalidRequest(format!(
                    "invalid `{action}` request: {err}"
                ))),
            )
        }
    }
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
            error: None,
        }
    }

    /// Builds a successful authentication response.
    #[must_use]
    pub fn asserted(id: String, credential_id: &[u8], response: ResponseData) -> Self {
        Self::created(id, credential_id, response)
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
            NativeRequest::Get(_) => panic!("expected create"),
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
            NativeRequest::Create(_) => panic!("expected get"),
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
}
