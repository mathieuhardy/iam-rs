//! Role-Based Access Control engine (feature = "authz-rbac").

use crate::error::IamError;
use crate::identity::PrincipalId;

pub use iam_pip::rbac::{Permission, PolicyStore, Role, RoleHierarchy, RoleId};

/// An RBAC authorization engine backed by a [`PolicyStore`].
///
/// Checks whether the requesting principal has any role that (transitively)
/// grants the requested permission.
pub struct RbacEngine<S: PolicyStore> {
    /// The policy storage backend.
    pub store: S,
}

impl<S: PolicyStore> RbacEngine<S> {
    /// Create a new engine with the given store.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Return `true` if `principal_id` has `permission` through any of their roles.
    pub fn has_permission(
        &self,
        principal_id: &PrincipalId,
        permission: &Permission,
    ) -> Result<bool, IamError> {
        let roles = self.store.get_roles_for(principal_id)?;
        for role in &roles {
            let perms = self.store.get_permissions_for(&role.id)?;
            if perms.iter().any(|p| p == permission) {
                return Ok(true);
            }
            // Check parent roles (single-level; deep traversal handled by implementations)
            for parent_id in &role.parent_roles {
                let parent_perms = self.store.get_permissions_for(parent_id)?;
                if parent_perms.iter().any(|p| p == permission) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}
