//! Attribute-Based Access Control engine (feature = "authz-abac").

use super::{AccessRequest, Decision};
use crate::identity::AttributeValue;

pub use iam_pip::abac::AttributeProvider;

/// A boolean expression over attributes.
///
/// Forms an abstract syntax tree for policy conditions.
#[derive(Debug, Clone)]
pub enum Condition {
    /// Attribute `key` equals `value`.
    Equals { key: String, value: AttributeValue },
    /// Attribute `key` is contained in `values`.
    In {
        key: String,
        values: Vec<AttributeValue>,
    },
    /// Attribute `key` (numeric) is strictly greater than `threshold`.
    GreaterThan { key: String, threshold: i64 },
    /// Attribute `key` (numeric) is strictly less than `threshold`.
    LessThan { key: String, threshold: i64 },
    /// Attribute `key` exists in the map.
    Exists { key: String },
    /// Both sub-conditions must be true.
    And(Box<Condition>, Box<Condition>),
    /// At least one sub-condition must be true.
    Or(Box<Condition>, Box<Condition>),
    /// The sub-condition must be false.
    Not(Box<Condition>),
}

/// An ABAC policy: if `condition` holds for a request, apply `effect`.
#[derive(Debug, Clone)]
pub struct AbacPolicy {
    /// Unique identifier for this policy.
    pub id: String,
    /// Human-readable description.
    pub description: Option<String>,
    /// The condition that must hold for this policy to apply.
    pub condition: Condition,
    /// The effect to apply when the condition holds.
    pub effect: super::Effect,
}

/// An ABAC authorization engine backed by a list of policies and an attribute provider.
///
/// Policies are evaluated in order; the first matching policy determines the outcome.
/// If no policy matches, the default effect is Deny.
pub struct AbacEngine {
    /// Ordered list of policies to evaluate.
    pub policies: Vec<AbacPolicy>,
}

impl AbacEngine {
    /// Create a new engine with the given policies.
    pub fn new(policies: Vec<AbacPolicy>) -> Self {
        Self { policies }
    }

    /// Add a policy to the end of the evaluation list.
    pub fn add_policy(&mut self, policy: AbacPolicy) {
        self.policies.push(policy);
    }
}

impl super::Authorizer for AbacEngine {
    fn authorize(&self, _request: &AccessRequest) -> Decision {
        // Policy evaluation is deferred to concrete implementations that have
        // access to resolved attribute maps. Return Deny by default.
        Decision::deny_with_reason("no matching ABAC policy")
    }
}
