//! # iam-pdp
//!
//! A trait-based IAM (Identity and Access Management) framework for Rust.
//!
//! This crate provides **interfaces only**: every module exposes traits and types,
//! not implementations. Use the `memory` feature to get in-memory implementations
//! suitable for testing. For production, plug in your own backend.
//!
//! ## Feature flags
//!
//! | Feature | Description |
//! |---------|-------------|
//! | `auth-webauthn` | FIDO2 / WebAuthn authenticator trait |
//! | `auth-otp` | HOTP / TOTP verifier trait |
//! | `auth-certificate` | Client-certificate authenticator trait |
//! | `auth-risk` | Risk-based / adaptive authentication |
//! | `authz-rbac` | Role-Based Access Control |
//! | `authz-abac` | Attribute-Based Access Control |
//! | `authz-rebac` | Relationship-Based Access Control |
//! | `authz-pbac` | Policy-Based Access Control |
//! | `token-jwt` | JWT / JWS / JWE |
//! | `token-session` | HTTP session store |
//! | `token-apikey` | API key management |
//! | `token-paseto` | PASETO v3/v4 |
//! | `token-cwt` | CBOR Web Token (RFC 8392) |
//! | `token-macaroon` | Macaroon capability delegation |
//! | `sso-oauth2` | OAuth 2.0 + PKCE |
//! | `sso-oidc` | OpenID Connect 1.0 |
//! | `sso-saml` | SAML 2.0 |
//! | `sso-authzen` | OpenID AuthZEN PDP API |
//! | `workload-spiffe` | SPIFFE / SPIRE workload identity |
//! | `workload-mtls` | Mutual-TLS policy |
//! | `pki` | Shared PKI types |
//! | `pki-acme` | ACME (RFC 8555) |
//! | `pki-cmp` | CMP (RFC 4210) |
//! | `pki-est` | EST (RFC 7030) |
//! | `pki-scep` | SCEP |
//! | `network-dot1x` | IEEE 802.1X + EAP |
//! | `network-radius` | RADIUS (RFC 2865) |
//! | `network-kerberos` | Kerberos v5 |
//! | `crypto` | Cryptographic primitive traits |
//! | `crypto-postquantum` | ML-KEM, ML-DSA, SLH-DSA (NIST PQC) |
//! | `assurance` | NIST SP 800-63 IAL / AAL / FAL |
//! | `lifecycle` | Identity lifecycle state machine |
//! | `lifecycle-scim` | SCIM 2.0 provisioning (RFC 7644) |
//! | `audit` | Audit event logging |
//! | `async` | Async variants of all boundary traits |
//! | `memory` | In-memory implementations for testing |
//!
//! ## Quick example (requires `memory` feature)
//!
//! ```rust,ignore
//! # #[cfg(feature = "memory")]
//! use iam_pdp::prelude::*;
//! # #[cfg(feature = "memory")]
//! use iam_pdp::memory::{MemoryAuthenticator, MemoryRbacEngine};
//!
//! # #[cfg(feature = "memory")]
//! # fn main() -> Result<(), IamError> {
//! let engine = IamEngine::builder()
//!     .authenticator(MemoryAuthenticator::default())
//!     .authorizer(MemoryRbacEngine::default())
//!     .build();
//!
//! let token = engine.login(Credential::Password {
//!     username: "alice".into(),
//!     password: "secret".into(),
//! })?;
//!
//! let ctx = engine.authenticate(&token.raw)?;
//! let allowed = engine.authorize(&ctx, "documents", "read").is_allowed();
//! # Ok(())
//! # }
//! ```

pub mod engine;
pub mod error;
pub mod identity;

#[cfg(feature = "assurance")]
pub mod assurance;

#[cfg(feature = "audit")]
pub mod audit;

// auth is always compiled (it holds the Authenticator trait used by the engine);
// individual sub-modules are feature-gated inside auth/mod.rs.
pub mod auth;

#[cfg(any(
    feature = "authz-rbac",
    feature = "authz-abac",
    feature = "authz-rebac",
    feature = "authz-pbac"
))]
pub mod authz;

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
    feature = "sso-oauth2",
    feature = "sso-oidc",
    feature = "sso-saml",
    feature = "sso-authzen"
))]
pub mod sso;

#[cfg(any(feature = "workload-spiffe", feature = "workload-mtls"))]
pub mod workload;

#[cfg(any(
    feature = "pki",
    feature = "pki-acme",
    feature = "pki-cmp",
    feature = "pki-est",
    feature = "pki-scep"
))]
pub mod pki;

#[cfg(any(
    feature = "network-dot1x",
    feature = "network-radius",
    feature = "network-kerberos"
))]
pub mod network;

#[cfg(any(feature = "crypto", feature = "crypto-postquantum"))]
pub mod crypto;

#[cfg(any(feature = "lifecycle", feature = "lifecycle-scim"))]
pub mod lifecycle;

#[cfg(feature = "memory")]
pub mod memory;

/// Commonly used types and traits re-exported for convenience.
///
/// ```rust,ignore
/// use iam_pdp::prelude::*;
/// ```
pub mod prelude {
    pub use crate::engine::IamEngine;
    pub use crate::error::IamError;
    pub use crate::identity::context::AuthContext;
    pub use crate::identity::principal::Principal;
    pub use crate::identity::{
        Action, AttributeValue, Attributes, Credential, PrincipalId, PrincipalKind, ResourceId,
        Timestamp,
    };

    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    pub use crate::token::{IssuedToken, TokenIssuer, TokenType, TokenValidator};

    #[cfg(any(
        feature = "authz-rbac",
        feature = "authz-abac",
        feature = "authz-rebac",
        feature = "authz-pbac"
    ))]
    pub use crate::authz::{AccessRequest, Authorizer, Decision, Effect};

    #[cfg(feature = "assurance")]
    pub use crate::assurance::{Aal, AssuranceLevel, AssuranceRequirement, Fal, Ial};

    #[cfg(feature = "audit")]
    pub use crate::audit::{AuditEvent, AuditEventKind, AuditLogger};
}
