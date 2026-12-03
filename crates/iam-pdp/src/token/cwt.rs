//! CBOR Web Token (CWT) traits — RFC 8392 (feature = "token-cwt").

use crate::error::IamError;
use crate::identity::context::AuthContext;
use super::IssuedToken;

/// Issues CBOR Web Tokens (RFC 8392).
///
/// CWTs are the CBOR / COSE equivalent of JWTs. They are compact and well-suited
/// to constrained environments (IoT, embedded, CBOR-native protocols).
pub trait CwtIssuer: Send + Sync {
    /// Issue a CWT from the given authentication context.
    ///
    /// Returns a CBOR-encoded, COSE-signed byte string wrapped in an [`IssuedToken`].
    fn issue_cwt(&self, context: &AuthContext) -> Result<IssuedToken, IamError>;
}

/// Validates CBOR Web Tokens (RFC 8392).
pub trait CwtValidator: Send + Sync {
    /// Verify and decode a CWT (hex- or base64url-encoded bytes), returning
    /// the embedded authentication context.
    fn validate_cwt(&self, raw: &str) -> Result<AuthContext, IamError>;
}
