//! Policy-Based Access Control data contracts.

use crate::PipError;

/// Outcome a policy produces when it applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyEffect {
    /// Grant access.
    Allow,

    /// Refuse access.
    Deny,
}

/// A stored policy targeting a resource and an action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy<PolicyId, Resource, Action> {
    /// Unique identifier.
    pub id: PolicyId,

    /// Human-readable description.
    pub description: Option<String>,

    /// Resource pattern this policy targets (`"*"` for any).
    pub resource: Resource,

    /// Action this policy targets (`"*"` for any).
    pub action: Action,

    /// Effect applied when the policy matches.
    pub effect: PolicyEffect,
}

/// A [`Policy`] whose parts are the ones `R` stores.
pub type RepositoryPolicy<R> = Policy<
    <R as PolicyRepository>::PolicyId,
    <R as PolicyRepository>::Resource,
    <R as PolicyRepository>::Action,
>;

/// Source of policies.
pub trait PolicyRepository: Send + Sync {
    /// Identifier of a policy
    type PolicyId;

    /// Resource custom type.
    type Resource;

    /// Action custom type.
    type Action;

    /// Policies applicable to `action` on `resource`, in evaluation order.
    fn get_applicable(
        &self,
        resource: &Self::Resource,
        action: &Self::Action,
    ) -> Result<Vec<RepositoryPolicy<Self>>, PipError>;
}
