//! Role-Based Access Control engine (feature = "authz-rbac").

use crate::error::IamError;

pub use iam_pip::rbac::{PolicyStore, Role, RoleHierarchy};

/// An RBAC authorization engine backed by a [`PolicyStore`].
///
/// Checks whether the requesting principal has any role that (transitively)
/// grants the requested permission.
pub struct RbacEngine<Store: PolicyStore> {
    /// The policy storage backend.
    pub store: Store,
}

impl<Store: PolicyStore> RbacEngine<Store> {
    /// Create a new engine with the given store.
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Return `true` if `principal_id` has `permission` through any of their roles.
    pub fn has_permission(
        &self,
        principal_id: &Store::PrincipalId,
        permission: &Store::Permission,
    ) -> Result<bool, IamError>
    where
        Store::Permission: PartialEq,
    {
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

#[cfg(test)]
mod tests {
    use super::{PolicyStore, RbacEngine, Role};
    use iam_pip::PipError;

    /// A store that picks `u64` as its role id, the way an integrator would.
    struct NumericStore;

    impl PolicyStore for NumericStore {
        type PrincipalId = String;
        type RoleId = u64;
        type Permission = String;

        fn get_roles_for(
            &self,
            principal_id: &Self::PrincipalId,
        ) -> Result<Vec<Role<u64>>, PipError> {
            match principal_id.as_str() {
                "alice" => Ok(vec![Role {
                    id: 1,
                    description: None,
                    parent_roles: vec![2],
                }]),
                _ => Ok(vec![]),
            }
        }

        fn get_permissions_for(&self, role_id: &u64) -> Result<Vec<String>, PipError> {
            match role_id {
                1 => Ok(vec!["documents:read".into()]),
                2 => Ok(vec!["documents:admin".into()]),
                _ => Err(PipError::not_found(
                    iam_pip::EntityKind::Role,
                    role_id.to_string(),
                )),
            }
        }
    }

    #[test]
    fn an_engine_builds_without_a_type_annotation() {
        // Regression guard: a dangling type parameter on `RbacEngine` makes
        // this line fail with E0282 while the crate itself still compiles,
        // because nothing else constructs an engine.
        let engine = RbacEngine::new(NumericStore);
        assert!(
            engine
                .store
                .get_roles_for(&"bob".to_string())
                .expect("store ok")
                .is_empty()
        );
    }

    #[test]
    fn a_direct_permission_is_granted() {
        let engine = RbacEngine::new(NumericStore);
        let granted = engine
            .has_permission(&"alice".to_string(), &"documents:read".to_string())
            .expect("store ok");
        assert!(granted);
    }

    #[test]
    fn a_parent_role_permission_is_granted() {
        let engine = RbacEngine::new(NumericStore);
        let granted = engine
            .has_permission(&"alice".to_string(), &"documents:admin".to_string())
            .expect("store ok");
        assert!(granted, "permissions of parent role 2 must be reachable");
    }

    #[test]
    fn an_unknown_permission_is_refused() {
        let engine = RbacEngine::new(NumericStore);
        let granted = engine
            .has_permission(&"alice".to_string(), &"documents:delete".to_string())
            .expect("store ok");
        assert!(!granted);
    }
}
