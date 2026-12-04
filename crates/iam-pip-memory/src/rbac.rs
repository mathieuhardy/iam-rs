//! In-memory [`PolicyStore`].

use std::collections::BTreeMap;
use std::sync::RwLock;

use iam_pip::PipError;
use iam_pip::rbac::{PolicyStore, Role};

type PrincipalId = String;
type RoleId = String;
type Permission = String;

/// In-memory role store, keyed by principal id.
///
/// Role ids are `String`s. A backend with its own id type picks a different
/// `RoleId`; this one keeps the simplest choice.
#[derive(Debug, Default)]
pub struct MemoryPolicyStore {
    /// principal id -> the roles directly assigned to it.
    assignments: RwLock<BTreeMap<PrincipalId, Vec<Role<RoleId>>>>,

    /// role id -> the permissions directly granted to it.
    permissions: RwLock<BTreeMap<RoleId, Vec<Permission>>>,
}

impl MemoryPolicyStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Assign `role` to `principal_id`, replacing any role with the same id.
    pub fn assign_role(&self, principal_id: impl Into<String>, role: Role<String>) {
        let mut guard = self.assignments.write().unwrap_or_else(|e| e.into_inner());

        let roles = guard.entry(principal_id.into()).or_default();
        roles.retain(|r| r.id != role.id);
        roles.push(role);
    }

    /// Grant `permission` to `role_id`. Granting the same permission twice is
    /// a no-op.
    pub fn grant(&self, role_id: impl Into<String>, permission: impl Into<String>) {
        let mut guard = self.permissions.write().unwrap_or_else(|e| e.into_inner());

        let permission = permission.into();
        let perms = guard.entry(role_id.into()).or_default();

        if !perms.contains(&permission) {
            perms.push(permission);
        }
    }
}

impl PolicyStore for MemoryPolicyStore {
    type PrincipalId = PrincipalId;
    type RoleId = RoleId;
    type Permission = Permission;

    fn get_roles_for(
        &self,
        principal_id: &Self::PrincipalId,
    ) -> Result<Vec<Role<Self::RoleId>>, PipError> {
        let guard = self.assignments.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(principal_id).cloned().unwrap_or_default())
    }

    fn get_permissions_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<Self::Permission>, PipError> {
        let guard = self.permissions.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(role_id).cloned().unwrap_or_default())
    }
}
