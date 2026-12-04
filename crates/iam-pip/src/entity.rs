//! The entity kinds a PIP method can address.

use std::fmt;

/// The kind of entity a PIP method addresses.
///
/// Shared by [`PipError::NotFound`](crate::PipError::NotFound) and the ABAC
/// attribute lookup, so that a consumer can tell a missing role from a missing
/// principal, and so that one identifier space can be split by kind (`"alice"`
/// may name both a principal and a resource).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EntityKind {
    /// A stored policy.
    Policy,

    /// A subject: user, service account, device, ...
    Principal,

    /// A resource access is requested on.
    Resource,

    /// A role in the RBAC model.
    Role,
}

impl EntityKind {
    /// The lowercase name used in error messages.
    ///
    /// ```
    /// use iam_pip::EntityKind;
    ///
    /// assert_eq!(EntityKind::Principal.as_str(), "principal");
    /// ```
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Principal => "principal",
            Self::Role => "role",
            Self::Policy => "policy",
            Self::Resource => "resource",
        }
    }
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
