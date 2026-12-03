//! Error type returned by every PIP trait.

use std::error::Error;
use std::fmt;

/// The kind of entity a PIP method addresses.
///
/// Shared by [`PipError::NotFound`] and the ABAC attribute lookup so that a
/// consumer can tell a missing role from a missing principal, and so that one
/// identifier space can be split by kind (`"alice"` may name both a principal
/// and a resource).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntityKind {
    /// A stored policy.
    Policy,

    /// A subject: user, service account, device, ...
    Principal,

    /// A role in the RBAC model.
    Role,

    /// A resource access is requested on.
    Resource,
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

/// Failure while fetching policy information from a backend.
#[derive(Debug, thiserror::Error)]
pub enum PipError {
    /// The requested entity does not exist.
    #[error("{entity} not found: {id}")]
    NotFound {
        /// Which kind of entity was looked up.
        entity: EntityKind,

        /// The identifier that was looked up.
        id: String,
    },

    /// The backend failed (connection lost, query error, timeout, ...).
    ///
    /// The underlying error is kept as the [`source`](Error::source) so the
    /// chain survives the crossing into the consumer's error type.
    #[error("backend error: {0}")]
    BackendError(#[source] Box<dyn Error + Send + Sync>),

    /// An unexpected internal error (poisoned lock, invariant violation, ...).
    #[error("internal error: {0}")]
    Internal(String),
}

impl PipError {
    /// Build a [`PipError::NotFound`].
    ///
    /// ```
    /// use iam_pip::{EntityKind, PipError};
    ///
    /// let err = PipError::not_found(EntityKind::Role, "admin");
    /// assert_eq!(err.to_string(), "role not found: admin");
    /// ```
    pub fn not_found(entity: EntityKind, id: impl Into<String>) -> Self {
        Self::NotFound {
            entity,
            id: id.into(),
        }
    }

    /// Build a [`PipError::BackendError`] from any backend error.
    ///
    /// ```
    /// use std::error::Error;
    /// use iam_pip::PipError;
    ///
    /// let err = PipError::backend(std::io::Error::other("connection reset"));
    /// assert_eq!(err.to_string(), "backend error: connection reset");
    /// assert!(err.source().is_some());
    /// ```
    pub fn backend(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::BackendError(source.into())
    }
}
