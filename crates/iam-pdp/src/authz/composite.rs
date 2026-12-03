//! Composite policy decision point that combines multiple authorizers.

use super::{AccessRequest, Authorizer, Decision, Effect};

/// Algorithm used to combine decisions from multiple authorizers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombiningAlgorithm {
    /// Any single Deny overrides all Allows. Used when safety is paramount.
    DenyOverrides,
    /// Any single Allow overrides all Denies. Used for permissive policies.
    AllowOverrides,
    /// Return the decision from the first authorizer that produces a result.
    FirstApplicable,
}

/// A Policy Decision Point that delegates to multiple [`Authorizer`]s and
/// combines their results using a [`CombiningAlgorithm`].
pub struct CompositePdp {
    /// Ordered list of sub-authorizers.
    authorizers: Vec<Box<dyn Authorizer>>,
    /// How to combine individual decisions into a final decision.
    algorithm: CombiningAlgorithm,
}

impl CompositePdp {
    /// Create a composite PDP with the given algorithm and no sub-authorizers.
    pub fn new(algorithm: CombiningAlgorithm) -> Self {
        Self {
            authorizers: Vec::new(),
            algorithm,
        }
    }

    /// Add a sub-authorizer.
    pub fn add_authorizer(mut self, authorizer: impl Authorizer + 'static) -> Self {
        self.authorizers.push(Box::new(authorizer));
        self
    }
}

impl Authorizer for CompositePdp {
    fn authorize(&self, request: &AccessRequest) -> Decision {
        if self.authorizers.is_empty() {
            return Decision::deny_with_reason("no sub-authorizers configured");
        }

        match self.algorithm {
            CombiningAlgorithm::DenyOverrides => {
                let mut any_allow = false;
                for auth in &self.authorizers {
                    let d = auth.authorize(request);
                    if d.effect == Effect::Deny {
                        return Decision::deny_with_reason(
                            d.reason
                                .unwrap_or_else(|| "denied by sub-authorizer".into()),
                        );
                    }
                    any_allow = true;
                }
                if any_allow {
                    Decision::allow_with_reason("all sub-authorizers allowed")
                } else {
                    Decision::deny_with_reason("no sub-authorizer allowed")
                }
            }

            CombiningAlgorithm::AllowOverrides => {
                let mut last_deny_reason: Option<String> = None;
                for auth in &self.authorizers {
                    let d = auth.authorize(request);
                    if d.effect == Effect::Allow {
                        return Decision::allow_with_reason(
                            d.reason
                                .unwrap_or_else(|| "allowed by sub-authorizer".into()),
                        );
                    }
                    last_deny_reason = d.reason;
                }
                Decision::deny_with_reason(
                    last_deny_reason.unwrap_or_else(|| "all sub-authorizers denied".into()),
                )
            }

            #[allow(clippy::never_loop)] // TODO: to be removed
            CombiningAlgorithm::FirstApplicable => {
                for auth in &self.authorizers {
                    let d = auth.authorize(request);
                    // Any non-indeterminate decision (Allow or Deny) is returned immediately.
                    return d;
                }
                Decision::deny_with_reason("no applicable sub-authorizer")
            }
        }
    }
}
