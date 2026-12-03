//! Error types for the IAM framework.
//!
//! All fallible operations in this crate return [`IamError`].

/// Unified error type covering all IAM failure modes.
#[derive(Debug, thiserror::Error)]
pub enum IamError {
    /// The credential was syntactically valid but could not be verified.
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    /// The credential is malformed or of an unexpected type.
    #[error("invalid credential: {0}")]
    InvalidCredential(String),

    /// The account exists but is locked (too many failures, admin lock, etc.).
    #[error("account locked: {0}")]
    AccountLocked(String),

    /// The account has been disabled and cannot authenticate.
    #[error("account disabled: {0}")]
    AccountDisabled(String),

    /// A second factor is required before access is granted.
    #[error("MFA required")]
    MfaRequired,

    /// The supplied token cannot be parsed or its signature is invalid.
    #[error("token invalid: {0}")]
    TokenInvalid(String),

    /// The token was valid but its `exp` claim is in the past.
    #[error("token expired")]
    TokenExpired,

    /// The token has been explicitly revoked.
    #[error("token revoked")]
    TokenRevoked,

    /// The principal is not permitted to perform `action` on `resource`.
    #[error("unauthorized: {action} on {resource}")]
    Unauthorized { resource: String, action: String },

    /// The session / token assurance level is below what the resource requires.
    #[error("insufficient assurance: required {required}, actual {actual}")]
    InsufficientAssurance { required: String, actual: String },

    /// A referenced policy does not exist.
    #[error("policy not found: {0}")]
    PolicyNotFound(String),

    /// A required role does not exist.
    #[error("role not found: {0}")]
    RoleNotFound(String),

    /// A required principal does not exist.
    #[error("principal not found: {0}")]
    PrincipalNotFound(String),

    /// A session could not be found by its identifier.
    #[error("session not found: {0}")]
    SessionNotFound(String),

    /// An API key could not be found or has been revoked.
    #[error("API key invalid: {0}")]
    ApiKeyInvalid(String),

    /// A cryptographic operation failed.
    #[error("cryptographic error: {0}")]
    CryptographicError(String),

    /// A certificate could not be validated.
    #[error("certificate error: {0}")]
    CertificateError(String),

    /// An operation on a PKI enrollment protocol failed.
    #[error("PKI error: {0}")]
    PkiError(String),

    /// An SSO / federation flow encountered an error.
    #[error("SSO error: {0}")]
    SsoError(String),

    /// An identity lifecycle transition is not allowed in the current state.
    #[error("lifecycle error: {0}")]
    LifecycleError(String),

    /// A SCIM operation failed.
    #[error("SCIM error: {0}")]
    ScimError(String),

    /// A network authentication protocol returned an error.
    #[error("network auth error: {0}")]
    NetworkAuthError(String),

    /// A required engine component (authenticator, authorizer, etc.) was not configured.
    #[error("not configured: {0}")]
    NotConfigured(String),

    /// An implementation-specific configuration is invalid.
    #[error("configuration error: {0}")]
    ConfigurationError(String),

    /// A backend / storage operation failed.
    #[error("backend error: {0}")]
    BackendError(String),

    /// A catch-all for unexpected internal errors.
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<iam_pip::PipError> for IamError {
    fn from(e: iam_pip::PipError) -> Self {
        match e {
            iam_pip::PipError::NotFound(s) => IamError::PrincipalNotFound(s),
            iam_pip::PipError::BackendError(s) => IamError::BackendError(s),
            iam_pip::PipError::Internal(s) => IamError::Internal(s),
        }
    }
}
