//! In-memory [`PolicyStore`].

use std::collections::{BTreeMap, HashSet};
use std::sync::RwLock;

use iam_pip::PipError;
use iam_pip::rbac::{PolicyStore, Role};

type SubjectId = String;
type RoleId = String;
type Permission = String;

/// In-memory role store, keyed by subject id.
///
/// Role ids are `String`s. A backend with its own id type picks a different
/// `RoleId`; this one keeps the simplest choice.
#[derive(Debug, Default)]
pub struct MemoryPolicyStore {
    /// list of roles.
    roles: RwLock<BTreeMap<RoleId, Role<RoleId>>>,

    /// subject id -> the roles directly assigned to it.
    assignments: RwLock<BTreeMap<SubjectId, HashSet<RoleId>>>,

    /// role id -> the permissions directly granted to it.
    permissions: RwLock<BTreeMap<RoleId, Vec<Permission>>>,
}

impl MemoryPolicyStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `role` without assigning it to any subject, replacing any role
    /// with the same id.
    pub fn add_role(&self, role: Role<String>) {
        let mut roles = self.roles.write().unwrap_or_else(|e| e.into_inner());
        roles.insert(role.id.clone(), role);
    }

    /// Assign `role` to `subject_id`, replacing any role with the same id.
    pub fn assign_role(&self, subject_id: impl Into<String>, role: Role<String>) {
        let mut roles = self.roles.write().unwrap_or_else(|e| e.into_inner());
        roles.insert(role.id.clone(), role.clone());

        let mut assignments = self.assignments.write().unwrap_or_else(|e| e.into_inner());
        let subject_roles = assignments.entry(subject_id.into()).or_default();
        subject_roles.insert(role.id);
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
    type SubjectId = SubjectId;
    type RoleId = RoleId;
    type Permission = Permission;

    fn get_role(&self, role_id: &Self::RoleId) -> Result<Option<Role<Self::RoleId>>, PipError> {
        let guard = self.roles.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(role_id).cloned())
    }

    fn get_roles_for(
        &self,
        subject_id: &Self::SubjectId,
    ) -> Result<Vec<Role<Self::RoleId>>, PipError> {
        let guard = self.assignments.read().unwrap_or_else(|e| e.into_inner());
        let role_ids = guard.get(subject_id).cloned().unwrap_or_default();

        let guard = self.roles.read().unwrap_or_else(|e| e.into_inner());
        let roles = role_ids
            .iter()
            .filter_map(|role_id| guard.get(role_id).cloned())
            .collect();

        Ok(roles)
    }

    fn get_permissions_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<Self::Permission>, PipError> {
        let guard = self.permissions.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(role_id).cloned().unwrap_or_default())
    }
}
