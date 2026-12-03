//! Policy-Based Access Control data contracts.

use crate::PipError;

/// Outcome a policy produces when it applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEffect {
    /// Grant access.
    Allow,
    /// Refuse access.
    Deny,
}

/// A stored policy targeting a resource and an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Unique identifier.
    pub id: String,
    /// Human-readable description.
    pub description: Option<String>,
    /// Resource pattern this policy targets (`"*"` for any).
    pub resource: String,
    /// Action this policy targets (`"*"` for any).
    pub action: String,
    /// Effect applied when the policy matches.
    pub effect: PolicyEffect,
}

/// Source of policies.
pub trait PolicyRepository: Send + Sync {
    /// Policies applicable to `action` on `resource`, in evaluation order.
    fn get_applicable(&self, resource: &str, action: &str) -> Result<Vec<Policy>, PipError>;
}
