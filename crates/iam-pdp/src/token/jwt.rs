//! JWT / JWS / JWE trait definitions (feature = "token-jwt").

use crate::error::IamError;
use crate::identity::context::AuthContext;
use super::{IssuedToken, claims::StandardClaims};

/// JSON Web Signature algorithms (RFC 7518 Section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwsAlgorithm {
    /// HMAC with SHA-256 (symmetric).
    HS256,
    /// HMAC with SHA-384 (symmetric).
    HS384,
    /// HMAC with SHA-512 (symmetric).
    HS512,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RS256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RS384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RS512,
    /// ECDSA with P-256 and SHA-256.
    ES256,
    /// ECDSA with P-384 and SHA-384.
    ES384,
    /// ECDSA with P-521 and SHA-512.
    ES512,
    /// RSASSA-PSS with SHA-256.
    PS256,
    /// RSASSA-PSS with SHA-384.
    PS384,
    /// RSASSA-PSS with SHA-512.
    PS512,
    /// Edwards-curve Digital Signature Algorithm (Ed25519).
    EdDSA,
    /// No signature (unsecured JWT, never use in production).
    None,
}

/// JSON Web Encryption key agreement / wrapping algorithms (RFC 7518 Section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JweAlgorithm {
    /// RSA-OAEP key wrapping.
    RsaOaep,
    /// RSA-OAEP-256 key wrapping.
    RsaOaep256,
    /// A128KW — AES 128-bit key wrapping.
    A128KW,
    /// A192KW — AES 192-bit key wrapping.
    A192KW,
    /// A256KW — AES 256-bit key wrapping.
    A256KW,
    /// ECDH-ES key agreement.
    EcdhEs,
    /// ECDH-ES + A128KW.
    EcdhEsA128KW,
    /// ECDH-ES + A256KW.
    EcdhEsA256KW,
    /// Direct use of a symmetric key.
    Dir,
}

/// Configuration for a JWT issuer.
#[derive(Debug, Clone)]
pub struct JwtConfig {
    /// Signing algorithm to use.
    pub algorithm: JwsAlgorithm,
    /// Token issuer claim (`iss`).
    pub issuer: String,
    /// Token lifetime in seconds.
    pub ttl_secs: u64,
    /// Expected audience (`aud`), if any.
    pub audience: Option<String>,
}

/// Issues JSON Web Tokens.
pub trait JwtIssuer: Send + Sync {
    /// Issue a JWT from the given authentication context.
    fn issue_jwt(&self, context: &AuthContext) -> Result<IssuedToken, IamError>;

    /// Issue a JWT from explicit standard claims.
    fn issue_from_claims(&self, claims: &StandardClaims) -> Result<IssuedToken, IamError>;
}

/// Validates JSON Web Tokens.
pub trait JwtValidator: Send + Sync {
    /// Parse and verify a compact-serialized JWT, returning the embedded context.
    fn validate_jwt(&self, token: &str) -> Result<AuthContext, IamError>;

    /// Parse a JWT and return only the standard claims without constructing a full context.
    fn parse_claims(&self, token: &str) -> Result<StandardClaims, IamError>;
}
