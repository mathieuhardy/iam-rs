//! PASETO (Platform-Agnostic Security Token) traits (feature = "token-paseto").

use super::IssuedToken;
use crate::error::IamError;
use crate::identity::context::AuthContext;

/// PASETO protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasetoVersion {
    /// PASETO v3 — uses P-384 (NIST) and AES-256-CTR-HMAC-SHA-384.
    V3,
    /// PASETO v4 — uses Ed25519 / XChaCha20-Poly1305.
    V4,
}

/// PASETO token purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasetoPurpose {
    /// Encrypted (symmetric) token — only the holder of the shared key can read it.
    Local,
    /// Signed (asymmetric) token — anyone with the public key can verify it.
    Public,
}

/// Issues PASETO tokens.
pub trait PasetoIssuer: Send + Sync {
    /// Issue a PASETO token from the given authentication context.
    fn issue_paseto(&self, context: &AuthContext) -> Result<IssuedToken, IamError>;

    /// Return the protocol version and purpose this issuer uses.
    fn version_and_purpose(&self) -> (PasetoVersion, PasetoPurpose);
}

/// Validates PASETO tokens.
pub trait PasetoValidator: Send + Sync {
    /// Verify and parse a PASETO token, returning the embedded context.
    fn validate_paseto(&self, token: &str) -> Result<AuthContext, IamError>;
}
