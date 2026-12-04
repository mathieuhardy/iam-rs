//! Role-Based Access Control data contracts.

use crate::PipError;

/// A role and its direct parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role<RoleId> {
    /// Unique identifier.
    pub id: RoleId,

    /// Human-readable description.
    pub description: Option<String>,

    /// Roles this role inherits permissions from (direct parents only).
    pub parent_roles: Vec<RoleId>,
}

/// Source of role assignments and role permissions.
pub trait PolicyStore: Send + Sync {
    /// Principal identifier to be provided when implementing this trait.
    type PrincipalId;

    /// Role identifier to be provided when implementing this trait.
    type RoleId;

    /// Permission type
    type Permission;

    /// Roles directly assigned to `principal_id`.
    fn get_roles_for(
        &self,
        principal_id: &Self::PrincipalId,
    ) -> Result<Vec<Role<Self::RoleId>>, PipError>;

    /// Permissions directly granted to `role_id` (inherited ones excluded).
    fn get_permissions_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<Self::Permission>, PipError>;
}
