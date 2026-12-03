//! Token issuance and validation traits.
//!
//! A [`TokenIssuer`] converts an [`AuthContext`] into a serialised token;
//! a [`TokenValidator`] does the reverse.

use crate::error::IamError;
use crate::identity::{context::AuthContext, Timestamp};

#[cfg(feature = "token-jwt")]
pub mod jwt;

#[cfg(feature = "token-paseto")]
pub mod paseto;

#[cfg(feature = "token-cwt")]
pub mod cwt;

#[cfg(feature = "token-session")]
pub mod session;

#[cfg(feature = "token-apikey")]
pub mod apikey;

#[cfg(feature = "token-macaroon")]
pub mod macaroon;

pub mod claims;

/// Which wire format the token uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenType {
    /// JSON Web Token (RFC 7519).
    Jwt,
    /// PASETO (Platform-Agnostic Security Token).
    Paseto,
    /// CBOR Web Token (RFC 8392).
    Cwt,
    /// Opaque session reference (server-side session).
    Session,
    /// Opaque API key.
    ApiKey,
    /// Macaroon.
    Macaroon,
    /// A custom or implementation-defined token type.
    Custom(String),
}

/// A token that has just been issued, ready to send to the caller.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    /// The serialised token string (or opaque reference).
    pub raw: String,
    /// Format of this token.
    pub token_type: TokenType,
    /// When this token expires (Unix seconds), if applicable.
    pub expires_at: Option<Timestamp>,
    /// The unique token identifier (JWT `jti`, session id, …).
    pub jti: Option<String>,
}

/// Issues tokens from an authenticated context.
pub trait TokenIssuer: Send + Sync {
    /// Serialise `context` into a token.
    fn issue(&self, context: &AuthContext) -> Result<IssuedToken, IamError>;
}

/// Validates a raw token string and reconstructs the [`AuthContext`].
pub trait TokenValidator: Send + Sync {
    /// Parse and verify `raw_token`, returning the embedded context.
    ///
    /// Returns [`IamError::TokenExpired`], [`IamError::TokenRevoked`], or
    /// [`IamError::TokenInvalid`] on failure.
    fn validate(&self, raw_token: &str) -> Result<AuthContext, IamError>;
}
