//! Audit event logging traits and types.
//!
//! Every IAM operation that affects security state should emit an [`AuditEvent`].
//! Implementations of [`AuditLogger`] decide where events go (database, SIEM, stdout, …).

use std::collections::HashMap;

/// Discriminant for a security-relevant event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEventKind {
    /// A login attempt was initiated (outcome not yet known).
    LoginAttempt,
    /// A login completed successfully.
    LoginSuccess,
    /// A login attempt failed.
    LoginFailure,
    /// An MFA challenge was issued to the user.
    MfaChallenged,
    /// The user successfully completed an MFA challenge.
    MfaSuccess,
    /// The user failed an MFA challenge.
    MfaFailure,
    /// A token (JWT, session, API key, …) was issued.
    TokenIssued,
    /// A presented token was validated successfully.
    TokenValidated,
    /// A token was explicitly revoked.
    TokenRevoked,
    /// A token was rejected because its `exp` claim is in the past.
    TokenExpired,
    /// An authorization check returned Allow.
    AuthorizationAllowed,
    /// An authorization check returned Deny.
    AuthorizationDenied,
    /// A request was rejected because the assurance level was too low.
    AssuranceInsufficient,
    /// An authorization policy was created, updated, or deleted.
    PolicyChanged,
    /// An account was locked.
    AccountLocked,
    /// A locked account was unlocked.
    AccountUnlocked,
    /// An identity was provisioned.
    IdentityProvisioned,
    /// An identity was deprovisioned.
    IdentityDeprovisioned,
    /// An identity was suspended.
    IdentitySuspended,
    /// An identity was reactivated.
    IdentityReactivated,
    /// A generic administrative action not covered by the above variants.
    AdminAction(String),
}

/// A single security-relevant event record.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// What happened.
    pub kind: AuditEventKind,
    /// The principal involved, if known.
    pub principal_id: Option<String>,
    /// The resource involved, if applicable.
    pub resource: Option<String>,
    /// The action attempted, if applicable.
    pub action: Option<String>,
    /// When the event occurred (Unix seconds).
    pub timestamp: u64,
    /// Free-form metadata (IP address, user-agent, request ID, …).
    pub metadata: HashMap<String, String>,
}

impl AuditEvent {
    /// Create an event with no optional fields populated.
    pub fn new(kind: AuditEventKind, timestamp: u64) -> Self {
        Self {
            kind,
            principal_id: None,
            resource: None,
            action: None,
            timestamp,
            metadata: HashMap::new(),
        }
    }
}

/// Sink for security audit events.
///
/// Implementations are responsible for durability, ordering, and delivery
/// guarantees appropriate to their deployment context.
pub trait AuditLogger: Send + Sync {
    /// Record a single audit event.
    ///
    /// This method must not block for more than a brief moment; implementations
    /// that need durable storage should write to an internal buffer and flush
    /// asynchronously.
    fn log(&self, event: AuditEvent);
}
