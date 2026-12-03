//! Policy-Based Access Control engine (feature = "authz-pbac").
//!
//! PBAC is a composing layer: it evaluates an ordered list of policies, each of
//! which may delegate to other engines (RBAC, ABAC, ReBAC).

use super::{AccessRequest, Decision};
use crate::identity::{Action, ResourceId};

pub use iam_pip::pbac::{Policy, PolicyEffect, PolicyRepository};

/// A policy-based authorization engine backed by a [`PolicyRepository`].
///
/// Optionally composes additional sub-engines (RBAC, ABAC, ReBAC) by delegating
/// to them when a policy does not produce a conclusive result.
pub struct PbacEngine<R: PolicyRepository> {
    /// The policy repository.
    pub repository: R,
    /// Sub-authorizers consulted when no explicit policy matches.
    pub fallback_authorizers: Vec<Box<dyn super::Authorizer>>,
}

impl<R: PolicyRepository> PbacEngine<R> {
    /// Create a new PBAC engine with no fallback authorizers.
    pub fn new(repository: R) -> Self {
        Self {
            repository,
            fallback_authorizers: Vec::new(),
        }
    }

    /// Add a fallback authorizer (consulted when no policy explicitly matches).
    pub fn with_fallback(mut self, authorizer: impl super::Authorizer + 'static) -> Self {
        self.fallback_authorizers.push(Box::new(authorizer));
        self
    }
}

impl<R: PolicyRepository<Resource = ResourceId, Action = Action> + Send + Sync> super::Authorizer
    for PbacEngine<R>
where
    R::PolicyId: std::fmt::Display,
{
    #[allow(clippy::never_loop)] // TODO: to be removed
    fn authorize(&self, request: &AccessRequest) -> Decision {
        let policies = match self
            .repository
            .get_applicable(&request.resource, &request.action)
        {
            Ok(p) => p,
            Err(e) => {
                return Decision::deny_with_reason(format!("policy repository error: {e}"));
            }
        };

        for policy in &policies {
            match policy.effect {
                PolicyEffect::Deny => {
                    return Decision::deny_with_reason(format!("denied by policy '{}'", policy.id));
                }
                PolicyEffect::Allow => {
                    return Decision::allow_with_reason(format!(
                        "allowed by policy '{}'",
                        policy.id
                    ));
                }
            }
        }

        // No explicit policy matched; consult fallbacks.
        for authorizer in &self.fallback_authorizers {
            let d = authorizer.authorize(request);
            if d.is_allowed() {
                return d;
            }
        }

        Decision::deny_with_reason("no applicable policy found")
    }
}
