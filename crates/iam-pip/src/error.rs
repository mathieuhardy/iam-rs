//! Error type returned by every PIP trait.

/// Failure while fetching policy information from a backend.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PipError {
    /// The requested entity (principal, role, policy, ...) does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// The backend failed (connection lost, query error, timeout, ...).
    #[error("backend error: {0}")]
    BackendError(String),

    /// An unexpected internal error (poisoned lock, invariant violation, ...).
    #[error("internal error: {0}")]
    Internal(String),
}
