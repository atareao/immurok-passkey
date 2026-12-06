//! WebAuthn building blocks: DTOs, P-256 crypto, attestation and assertions.
//!
//! [`assertion`], [`attestation`], [`crypto`] and [`types`] are free of I/O.
//! [`flow`] orchestrates storage and user verification for the `create` and
//! `get` use cases.

pub mod assertion;
pub mod attestation;
pub mod crypto;
pub mod flow;
pub mod types;

pub use assertion::{build_auth_data as build_assertion_auth_data, signing_payload};
pub use attestation::{build_attestation_object, build_auth_data as build_attestation_auth_data};
pub use crypto::{CredentialKeypair, generate_credential_id};
pub use flow::{Verifier, handle};
pub use types::{
    CreateRequest, CredentialDescriptor, DiscoverableCredential, DiscoverableRequest, GetRequest,
    NativeRequest, NativeResponse, ResponseData, RpEntity, UserEntity,
};
