//! Role-Based Access Control data contracts.

use crate::PipError;

/// A role and its direct parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role<RoleId> {
    /// Unique identifier.
    pub id: RoleId,

    /// Human-readable description.
    pub description: Option<String>,

    /// Roles this role inherits permissions from.
    pub junior_roles: Vec<RoleId>,
}

/// Source of role assignments and role permissions.
pub trait PolicyStore: Send + Sync {
    /// Subject identifier to be provided when implementing this trait.
    type SubjectId;

    /// Role identifier to be provided when implementing this trait.
    type RoleId;

    /// Permission type
    type Permission: PartialEq;

    /// Look up a role by its id.
    ///
    /// Returns `None` when no role with that id exists (not a [`PipError::NotFound`]:
    /// a missing role during traversal is a data inconsistency, not a query failure,
    /// so the caller decides how to handle it).
    fn get_role(&self, role_id: &Self::RoleId) -> Result<Option<Role<Self::RoleId>>, PipError>;

    /// Roles directly assigned to `subject_id`.
    fn get_roles_for(
        &self,
        subject_id: &Self::SubjectId,
    ) -> Result<Vec<Role<Self::RoleId>>, PipError>;

    /// Permissions directly granted to `role_id` (inherited ones excluded).
    fn get_permissions_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<Self::Permission>, PipError>;
}
