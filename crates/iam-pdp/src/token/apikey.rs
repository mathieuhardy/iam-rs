//! API key management traits (feature = "token-apikey").

use crate::error::IamError;
use crate::identity::{PrincipalId, Timestamp};

/// An opaque API key string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApiKey(pub String);

impl ApiKey {
    /// Wrap a raw string as an API key.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Return the raw key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Metadata associated with an API key.
#[derive(Debug, Clone)]
pub struct ApiKeyMetadata {
    /// Unique identifier for this key (not the secret itself).
    pub id: String,
    /// The principal this key belongs to.
    pub owner_id: PrincipalId,
    /// Human-readable name / description for the key.
    pub name: Option<String>,
    /// Scopes this key is restricted to (e.g. `["read:documents"]`).
    pub scopes: Vec<String>,
    /// When the key was created (Unix seconds).
    pub created_at: Timestamp,
    /// When the key expires, if applicable (Unix seconds).
    pub expires_at: Option<Timestamp>,
    /// Whether the key has been revoked.
    pub revoked: bool,
}

/// Storage and lookup backend for API keys.
pub trait ApiKeyStore: Send + Sync {
    /// Look up and return the metadata for the given `key`.
    ///
    /// Returns [`IamError::ApiKeyInvalid`] if not found or revoked.
    fn lookup(&self, key: &ApiKey) -> Result<ApiKeyMetadata, IamError>;

    /// Return `true` if the key is valid (exists, not expired, not revoked).
    fn validate(&self, key: &ApiKey) -> Result<bool, IamError>;

    /// Create and store a new API key for `owner_id` with the given scopes.
    ///
    /// Returns the generated key (shown to the caller once; the store keeps
    /// only a hash).
    fn create(
        &self,
        owner_id: &PrincipalId,
        name: Option<String>,
        scopes: Vec<String>,
        ttl_secs: Option<u64>,
    ) -> Result<ApiKey, IamError>;

    /// Permanently revoke an API key.
    fn revoke(&self, key: &ApiKey) -> Result<(), IamError>;

    /// Return all API keys for a given owner.
    fn list_for_owner(&self, owner_id: &PrincipalId) -> Result<Vec<ApiKeyMetadata>, IamError>;
}
