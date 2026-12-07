//! In-memory [`PolicyRepository`].

use std::sync::RwLock;

use iam_pip::PipError;
use iam_pip::pbac::{Policy, PolicyRepository, RepositoryPolicy};

/// In-memory policy repository.
///
/// Returns policies in insertion order, which is the evaluation order the
/// contract promises. Matching is a superset: a policy whose `resource` or
/// `action` is `"*"` is returned for every request, and narrowing it down is
/// the Policy Decision Point's job.
#[derive(Debug, Default)]
pub struct MemoryPolicyRepository {
    policies: RwLock<Vec<Policy<String, String, String>>>,
}

impl MemoryPolicyRepository {
    /// Create an empty repository.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a policy. Evaluation order follows insertion order.
    pub fn add(&self, policy: Policy<String, String, String>) {
        let mut guard = self.policies.write().unwrap_or_else(|e| e.into_inner());
        guard.push(policy);
    }
}

impl PolicyRepository for MemoryPolicyRepository {
    type PolicyId = String;
    type Resource = String;
    type Action = String;

    fn get_applicable(
        &self,
        resource: &Self::Resource,
        action: &Self::Action,
    ) -> Result<Vec<RepositoryPolicy<Self>>, PipError> {
        let guard = self.policies.read().unwrap_or_else(|e| e.into_inner());

        let policies = guard
            .iter()
            .filter(|p| {
                (p.resource == "*" || p.resource == *resource)
                    && (p.action == "*" || p.action == *action)
            })
            .cloned()
            .collect();

        Ok(policies)
    }
}
