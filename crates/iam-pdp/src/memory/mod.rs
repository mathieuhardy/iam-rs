//! In-memory implementations for testing.
//!
//! **Do not use in production.** These implementations use plain `HashMap`s
//! protected by `Mutex`s, store tokens as base64url-encoded JSON, and
//! verify passwords with plain-text comparison.
//!
//! Enable with `features = ["memory"]`.

pub mod auth;
pub use auth::{MemoryAuthenticator, MemoryOtpVerifier, MemoryPasswordVerifier};

#[cfg(any(
    feature = "authz-rbac",
    feature = "authz-abac",
    feature = "authz-rebac",
    feature = "authz-pbac"
))]
pub mod authz;

#[cfg(any(
    feature = "authz-rbac",
    feature = "authz-abac",
    feature = "authz-rebac",
    feature = "authz-pbac"
))]
pub use authz::{MemoryAbacEngine, MemoryRbacEngine, MemoryRelationshipStore};

#[cfg(any(
    feature = "token-jwt",
    feature = "token-session",
    feature = "token-apikey",
    feature = "token-paseto",
    feature = "token-cwt",
    feature = "token-macaroon"
))]
pub mod token;

#[cfg(any(
    feature = "token-jwt",
    feature = "token-session",
    feature = "token-apikey",
    feature = "token-paseto",
    feature = "token-cwt",
    feature = "token-macaroon"
))]
pub use token::{MemoryApiKeyStore, MemoryJwtIssuer, MemorySessionStore};

#[cfg(feature = "audit")]
pub mod audit;

#[cfg(feature = "audit")]
pub use audit::MemoryAuditLogger;
