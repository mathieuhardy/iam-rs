//! Principal and attribute types.

use crate::identity::PrincipalId;

pub use iam_pip::{AttributeValue, Attributes};

/// Discriminates the kind of principal represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalKind {
    /// A human end-user.
    User,
    /// A non-human automated actor (CI/CD pipeline, microservice, …).
    ServiceAccount,
    /// A physical or virtual device.
    Device,
    /// An unauthenticated or guest caller.
    Anonymous,
}

/// An authenticated or unauthenticated entity that can request access to resources.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Globally unique identifier for this principal.
    pub id: PrincipalId,
    /// The kind of principal (user, service account, device, anonymous).
    pub kind: PrincipalKind,
    /// Arbitrary attributes attached to this principal (department, clearance, …).
    pub attributes: Attributes,
}

impl Principal {
    /// Construct a new principal with no attributes.
    pub fn new(id: impl Into<String>, kind: PrincipalKind) -> Self {
        Self {
            id: id.into(),
            kind,
            attributes: Attributes::new(),
        }
    }

    /// Return `true` if this is an anonymous principal.
    pub fn is_anonymous(&self) -> bool {
        self.kind == PrincipalKind::Anonymous
    }
}
