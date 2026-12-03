//! Identity lifecycle state machine.

#[cfg(feature = "lifecycle-scim")]
pub mod scim;

/// The lifecycle state of an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    /// The identity is active and can authenticate.
    Active,
    /// The identity has been temporarily suspended (e.g. leave of absence).
    Suspended,
    /// The identity is scheduled for deletion but has not been removed yet.
    PendingDeletion,
    /// The identity has been permanently deleted and can no longer be used.
    Deleted,
}

/// A transition between lifecycle states, including who triggered it.
#[derive(Debug, Clone)]
pub struct LifecycleTransition {
    /// The state before the transition.
    pub from: LifecycleState,
    /// The state after the transition.
    pub to: LifecycleState,
    /// The principal that triggered the transition.
    pub triggered_by: Option<String>,
    /// When the transition occurred (Unix seconds).
    pub timestamp: u64,
    /// Optional human-readable reason.
    pub reason: Option<String>,
}

/// Manages the lifecycle of identity principals.
///
/// Implementations are responsible for persisting state transitions and
/// emitting audit events (if audit is configured).
pub trait IdentityLifecycle: Send + Sync {
    /// Provision a new identity and return its initial state.
    fn provision(
        &self,
        principal_id: &str,
        triggered_by: Option<&str>,
    ) -> Result<LifecycleTransition, crate::error::IamError>;

    /// Suspend an active identity.
    fn suspend(
        &self,
        principal_id: &str,
        reason: Option<&str>,
        triggered_by: Option<&str>,
    ) -> Result<LifecycleTransition, crate::error::IamError>;

    /// Reactivate a suspended identity.
    fn reactivate(
        &self,
        principal_id: &str,
        triggered_by: Option<&str>,
    ) -> Result<LifecycleTransition, crate::error::IamError>;

    /// Deprovision (delete) an identity.
    fn deprovision(
        &self,
        principal_id: &str,
        triggered_by: Option<&str>,
    ) -> Result<LifecycleTransition, crate::error::IamError>;

    /// Return the current lifecycle state of an identity.
    fn state(&self, principal_id: &str) -> Result<LifecycleState, crate::error::IamError>;

    /// Return the full transition history for an identity.
    fn history(
        &self,
        principal_id: &str,
    ) -> Result<Vec<LifecycleTransition>, crate::error::IamError>;
}
