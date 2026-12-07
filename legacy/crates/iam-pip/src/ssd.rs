//! # Static Separation of Duty (SSD)
//!
//! NIST RBAC2 constrains user-role assignment with SSD sets:
//!
//! ```text
//! SSD ⊆ P(ROLES) × ℕ
//! ```
//!
//! Each SSD set is `(conflicting_roles, n)`: a subject may hold at most
//! `n − 1` roles from `conflicting_roles`. The common case is `n = 2`, a
//! mutually exclusive pair such as `({ auditor, approver }, 2)`.
//!
//! Dynamic Separation of Duty (DSD) constrains role *activation* within a
//! session. Sessions are a runtime concept, so DSD is not part of this crate.

use crate::PipError;

/// One Static Separation-of-Duty constraint.
///
/// A subject may hold at most `max - 1` roles from `roles` simultaneously.
/// The common case is `max = 2` (a mutually exclusive pair).
///
/// NIST notation: `(conflicting_roles_set, n)` where n = `max`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsdConstraint<RoleId> {
    /// Unique identifier for this constraint.
    pub id: String,

    /// The set of conflicting roles.
    pub roles: Vec<RoleId>,

    /// Upper bound: a subject may hold at most `max - 1` roles from `roles`.
    pub max: usize,
}

/// Source of Static Separation-of-Duty (SSD) constraints.
///
/// Before a role is assigned to a subject, the caller loads the constraints
/// that mention that role with [`Self::constraints_for`] and rejects the
/// assignment when the subject would then hold `max` or more roles from the
/// same constraint set.
pub trait SsdStore: Send + Sync {
    /// Role identifier used by this store.
    type RoleId;

    /// All SSD constraints declared in this store.
    fn get_constraints(&self) -> Result<Vec<SsdConstraint<Self::RoleId>>, PipError>;

    /// SSD constraints that mention `role_id`.
    ///
    /// A subset of [`Self::get_constraints`], provided so the caller does not
    /// have to load every constraint when checking a single role. A role no
    /// constraint mentions yields an empty vector, not an error.
    fn constraints_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<SsdConstraint<Self::RoleId>>, PipError>;
}
