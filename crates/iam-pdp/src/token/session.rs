//! HTTP session management traits (feature = "token-session").

use crate::error::IamError;
use crate::identity::{PrincipalId, Timestamp, context::AuthContext};
use std::collections::HashMap;

/// An opaque session identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(pub String);

impl SessionId {
    /// Wrap a raw string as a session identifier.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Return the raw string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Data stored server-side for a session.
#[derive(Debug, Clone)]
pub struct SessionData {
    /// The session identifier.
    pub id: SessionId,
    /// The principal this session belongs to.
    pub principal_id: PrincipalId,
    /// When the session was created (Unix seconds).
    pub created_at: Timestamp,
    /// When the session expires (Unix seconds).
    pub expires_at: Timestamp,
    /// When the session was last accessed (Unix seconds).
    pub last_accessed_at: Timestamp,
    /// Arbitrary session-level metadata (device fingerprint, user agent, …).
    pub metadata: HashMap<String, String>,
}

/// Persistent storage for server-side sessions.
pub trait SessionStore: Send + Sync {
    /// Create a new session and return its data.
    fn create(&self, principal_id: &PrincipalId, ttl_secs: u64) -> Result<SessionData, IamError>;

    /// Retrieve a session by its identifier.
    ///
    /// Returns [`IamError::SessionNotFound`] if the session does not exist or
    /// has already been deleted.
    fn get(&self, id: &SessionId) -> Result<SessionData, IamError>;

    /// Extend the session TTL and update `last_accessed_at`.
    fn refresh(&self, id: &SessionId, ttl_secs: u64) -> Result<SessionData, IamError>;

    /// Invalidate the session, preventing future use.
    fn revoke(&self, id: &SessionId) -> Result<(), IamError>;

    /// Return all active sessions for a given principal.
    fn list_for_principal(&self, principal_id: &PrincipalId) -> Result<Vec<SessionData>, IamError>;

    /// Revoke all sessions for a principal (e.g. on password change or account lock).
    fn revoke_all_for_principal(&self, principal_id: &PrincipalId) -> Result<(), IamError>;

    /// Return the [`AuthContext`] embedded in the session, if the session is valid.
    fn to_auth_context(&self, id: &SessionId) -> Result<AuthContext, IamError>;
}
