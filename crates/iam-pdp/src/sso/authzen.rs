//! OpenID AuthZEN PDP API traits (feature = "sso-authzen").
//!
//! AuthZEN standardises the HTTP API between Policy Enforcement Points (PEPs)
//! and Policy Decision Points (PDPs). See <https://openid.net/specs/openid-authzen-1_0.html>.

use crate::error::IamError;
use std::collections::HashMap;

/// A subject in an AuthZEN access evaluation request.
#[derive(Debug, Clone)]
pub struct AuthZenSubject {
    /// Subject type (e.g. `"user"`, `"service"`).
    pub subject_type: String,
    /// Attributes about the subject.
    pub properties: HashMap<String, String>,
}

/// A resource in an AuthZEN access evaluation request.
#[derive(Debug, Clone)]
pub struct AuthZenResource {
    /// Resource type (e.g. `"document"`, `"endpoint"`).
    pub resource_type: String,
    /// Attributes about the resource.
    pub properties: HashMap<String, String>,
}

/// An action in an AuthZEN access evaluation request.
#[derive(Debug, Clone)]
pub struct AuthZenAction {
    /// Action name (e.g. `"read"`, `"write"`, `"delete"`).
    pub name: String,
    /// Additional action properties.
    pub properties: HashMap<String, String>,
}

/// An AuthZEN access evaluation request (single decision).
#[derive(Debug, Clone)]
pub struct AuthZenRequest {
    /// The subject requesting access.
    pub subject: AuthZenSubject,
    /// The resource being accessed.
    pub resource: AuthZenResource,
    /// The action being attempted.
    pub action: AuthZenAction,
    /// Environmental context.
    pub context: HashMap<String, String>,
}

/// The PDP's decision on a single access evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthZenDecision {
    /// Access is granted.
    Permit,
    /// Access is denied.
    Deny,
}

/// The response to a single AuthZEN access evaluation request.
#[derive(Debug, Clone)]
pub struct AuthZenResponse {
    /// The access decision.
    pub decision: AuthZenDecision,
    /// Optional context returned by the PDP (e.g. obligations, advice).
    pub context: HashMap<String, String>,
}

/// An AuthZEN Policy Decision Point (PDP) client.
///
/// PEPs (middleware, API gateways, …) call this to query a remote or local PDP
/// using the OpenID AuthZEN HTTP API.
pub trait AuthZenClient: Send + Sync {
    /// Evaluate a single access request.
    fn evaluate(&self, request: &AuthZenRequest) -> Result<AuthZenResponse, IamError>;

    /// Evaluate multiple access requests in a single round-trip (batch evaluation).
    fn evaluate_batch(
        &self,
        requests: &[AuthZenRequest],
    ) -> Result<Vec<AuthZenResponse>, IamError>;
}
