//! Authorization traits and types.
//!
//! The central concept is the [`Authorizer`] trait: given an [`AccessRequest`],
//! it returns a [`Decision`] (Allow or Deny). Different sub-modules implement
//! RBAC, ABAC, ReBAC, and policy-based engines, each of which implements this
//! trait and can be composed via [`composite`].

use crate::identity::{Action, Attributes, ResourceId, Timestamp, principal::Principal};

#[cfg(feature = "authz-rbac")]
pub mod rbac;

#[cfg(feature = "authz-abac")]
pub mod abac;

#[cfg(feature = "authz-rebac")]
pub mod rebac;

#[cfg(feature = "authz-pbac")]
pub mod pbac;

pub mod composite;

/// All contextual data about a single authorization request.
#[derive(Debug, Clone)]
pub struct AccessRequest {
    /// The principal attempting the action.
    pub subject: Principal,
    /// The resource being accessed.
    pub resource: ResourceId,
    /// The action the principal wants to perform.
    pub action: Action,
    /// Environmental and request-level context.
    pub context: RequestContext,
}

/// Environmental context accompanying an access request.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// Source IP address, if available.
    pub ip: Option<String>,
    /// When the request was made (Unix seconds).
    pub timestamp: Timestamp,
    /// Arbitrary attributes about the request (HTTP headers, device info, …).
    pub attributes: Attributes,
}

impl RequestContext {
    /// Create a minimal context with just a timestamp.
    pub fn at(timestamp: Timestamp) -> Self {
        Self {
            ip: None,
            timestamp,
            attributes: Attributes::new(),
        }
    }
}

/// Whether access should be granted or denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Access is granted.
    Allow,
    /// Access is denied.
    Deny,
}

/// The outcome of an authorization evaluation.
#[derive(Debug, Clone)]
pub struct Decision {
    /// Whether access is granted.
    pub effect: Effect,
    /// Human-readable explanation of why this decision was reached.
    pub reason: Option<String>,
}

impl Decision {
    /// Construct a simple Allow decision with no explanation.
    pub fn allow() -> Self {
        Self {
            effect: Effect::Allow,
            reason: None,
        }
    }

    /// Construct a simple Deny decision with no explanation.
    pub fn deny() -> Self {
        Self {
            effect: Effect::Deny,
            reason: None,
        }
    }

    /// Construct an Allow decision with an explanatory message.
    pub fn allow_with_reason(reason: impl Into<String>) -> Self {
        Self {
            effect: Effect::Allow,
            reason: Some(reason.into()),
        }
    }

    /// Construct a Deny decision with an explanatory message.
    pub fn deny_with_reason(reason: impl Into<String>) -> Self {
        Self {
            effect: Effect::Deny,
            reason: Some(reason.into()),
        }
    }

    /// Return `true` if the decision is Allow.
    pub fn is_allowed(&self) -> bool {
        self.effect == Effect::Allow
    }
}

/// Evaluates an access request and returns a decision.
///
/// Implementations are side-effect-free: they read policy state but do not
/// mutate it. Each authorization model (RBAC, ABAC, ReBAC, PBAC) provides its
/// own implementation; they can be composed using [`composite::CompositePdp`].
pub trait Authorizer: Send + Sync {
    /// Evaluate the request and return Allow or Deny with an optional reason.
    fn authorize(&self, request: &AccessRequest) -> Decision;
}
