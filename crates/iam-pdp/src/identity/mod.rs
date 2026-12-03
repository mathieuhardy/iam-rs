//! Core identity types: principals, credentials, and authentication context.

pub mod context;
pub mod credential;
pub mod principal;

// Fundamental scalar type aliases used throughout the crate.

/// Opaque identifier for any principal (user, service account, device, …).
pub type PrincipalId = String;

/// Opaque identifier for a resource that can be protected.
pub type ResourceId = String;

/// An action that a principal attempts to perform on a resource.
pub type Action = String;

/// Unix timestamp in seconds.
pub type Timestamp = u64;

pub use context::AuthContext;
pub use credential::Credential;
pub use iam_pip::{AttributeValue, Attributes};
pub use principal::{Principal, PrincipalKind};
