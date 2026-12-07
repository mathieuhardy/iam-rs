//! Credential types submitted by callers during authentication.

/// The credential a caller presents to prove their identity.
///
/// Each variant maps to a different authentication method. An [`Authenticator`][crate::auth::Authenticator]
/// implementation declares which variants it [`accepts`][crate::auth::Authenticator::accepts].
#[derive(Debug, Clone)]
pub enum Credential {
    /// Username + plaintext password (transport must be TLS-protected).
    Password {
        /// The account identifier (email, login name, …).
        username: String,
        /// The plaintext password submitted by the caller.
        password: String,
    },
    /// Opaque API key string.
    ApiKey(String),
    /// One-time password submitted alongside a username.
    Otp {
        /// The account identifier.
        username: String,
        /// The one-time code (HOTP or TOTP).
        code: String,
    },
    /// WebAuthn / FIDO2 assertion response.
    WebAuthn {
        /// The account identifier the assertion is for.
        username: String,
        /// Raw CBOR-encoded authenticator response bytes.
        response: Vec<u8>,
    },
    /// DER-encoded X.509 client certificate.
    Certificate(Vec<u8>),
    /// Bearer token (JWT, PASETO, opaque reference, …).
    BearerToken(String),
}
