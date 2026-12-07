//! Authentication context produced after a successful login.

use crate::identity::{Timestamp, principal::Principal};

#[cfg(feature = "assurance")]
use crate::assurance::AssuranceLevel;

/// A claim set carried inside a token or session.
///
/// Keys are standard JWT claim names or custom namespaced names.
/// Values are stored as strings; callers parse them as needed.
pub type ClaimSet = std::collections::HashMap<String, String>;

/// The result of a successful authentication event.
///
/// An `AuthContext` is produced by an [`Authenticator`][crate::auth::Authenticator]
/// and is the input to every authorization check.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// The authenticated principal.
    pub principal: Principal,

    /// Claims carried by the token or session (sub, iss, aud, roles, …).
    pub claims: ClaimSet,

    /// When the authentication event occurred (Unix seconds).
    pub authenticated_at: Timestamp,

    /// When this context expires; `None` means it does not expire.
    pub expires_at: Option<Timestamp>,

    /// The session identifier, if the authentication is session-backed.
    pub session_id: Option<String>,

    /// NIST SP 800-63 assurance level reached during this authentication.
    ///
    /// Only present when the `assurance` feature is enabled.
    #[cfg(feature = "assurance")]
    pub assurance: Option<AssuranceLevel>,
}

impl AuthContext {
    /// Return `true` if the context has an expiry set and that expiry is in the past.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.expires_at.map(|exp| now >= exp).unwrap_or(false)
    }

    /// Retrieve the value of a named claim.
    pub fn claim(&self, key: &str) -> Option<&str> {
        self.claims.get(key).map(String::as_str)
    }
}
