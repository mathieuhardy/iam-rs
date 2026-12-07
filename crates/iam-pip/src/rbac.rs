//! # Role-Based Access Control (RBAC)
//!
//! Role-Based Access Control (RBAC) is an access control model in which
//! permissions are assigned to roles, and roles are assigned to users
//! (subjects). A subject obtains permissions through its assigned roles.
//!
//! ## NIST terminology and implementation coverage
//!
//! This module follows the NIST RBAC terminology. The following table maps
//! the NIST concepts to their Rust representations and indicates the current
//! implementation coverage.
//!
//! | NIST concept                                     | Rust representation            |
//! |--------------------------------------------------|--------------------------------|
//! | USERS                                            | `PolicyStore::SubjectId`       |
//! | ROLES                                            | `Role<RoleId>`                 |
//! | PRMS                                             | `PolicyStore::Permission`      |
//! | UA forward (user → roles)                        | `get_roles_for(subject_id)`    |
//! | PA forward (role → permissions)                  | `get_permissions_for(role_id)` |
//! | RH (direct junior roles stored on a role)        | `Role::junior_roles`           |
//! | RH (role lookup by ID, needed for PDP traversal) | `get_role(role_id)`            |
//! | SSD constraints                                  | —                              |
//! | DSD constraints                                  | —                              |
//! | UA inverse (role → users)                        | —                              |
//! | PA inverse (permission → roles)                  | —                              |
//!
//! ## Role hierarchy
//!
//! RBAC supports role hierarchies (RH), where roles can inherit permissions
//! from other roles.
//!
//! We use the notation `senior ≥ junior` to express that a senior role
//! inherits permissions from a junior role.
//!
//! In other words, if `senior ≥ junior`, then every permission granted to
//! `junior` is also available to `senior`. The relationship is directional:
//! permissions flow from junior roles towards senior roles, not the other
//! way around.
//!
//! Each [`Role`] stores its direct `junior_roles`. These are the roles from
//! which it inherits permissions. A role's effective permissions are
//! therefore the union of its directly granted permissions and the effective
//! permissions of its junior roles, recursively.
//!
//! ## Example
//!
//! The following example illustrates a minimal in-memory implementation
//! of [`PolicyStore`].
//!
//! ```
//! use std::collections::HashMap;
//!
//! use iam_pip::rbac::{PolicyStore, Role};
//! use iam_pip::PipError;
//!
//! struct InMemoryPolicyStore {
//!     roles: HashMap<String, Role<String>>,
//!     assignments: HashMap<String, Vec<String>>,
//!     permissions: HashMap<String, Vec<String>>,
//! }
//!
//! impl PolicyStore for InMemoryPolicyStore {
//!     type SubjectId = String;
//!     type RoleId = String;
//!     type Permission = String;
//!
//!     fn get_role(
//!         &self,
//!         role_id: &Self::RoleId,
//!     ) -> Result<Option<Role<Self::RoleId>>, PipError> {
//!         Ok(self.roles.get(role_id).cloned())
//!     }
//!
//!     fn get_roles_for(
//!         &self,
//!         subject_id: &Self::SubjectId,
//!     ) -> Result<Vec<Role<Self::RoleId>>, PipError> {
//!         Ok(self.assignments
//!             .get(subject_id)
//!             .into_iter()
//!             .flatten()
//!             .filter_map(|id| self.roles.get(id).cloned())
//!             .collect())
//!     }
//!
//!     fn get_permissions_for(
//!         &self,
//!         role_id: &Self::RoleId,
//!     ) -> Result<Vec<Self::Permission>, PipError> {
//!         Ok(self.permissions
//!             .get(role_id)
//!             .cloned()
//!             .unwrap_or_default())
//!     }
//! }
//!
//! fn main() {
//!     let mut roles = HashMap::new();
//!     let mut assignments = HashMap::new();
//!     let mut permissions = HashMap::new();
//!
//!     // The admin role inherits permissions from the reader role.
//!     roles.insert(
//!         "admin".to_string(),
//!         Role {
//!             id: "admin".to_string(),
//!             description: Some("Administrator".into()),
//!             junior_roles: vec!["reader".to_string()],
//!         },
//!     );
//!
//!     roles.insert(
//!         "reader".to_string(),
//!         Role {
//!             id: "reader".to_string(),
//!             description: Some("Reader".into()),
//!             junior_roles: vec![],
//!         },
//!     );
//!
//!     // Alice is an administrator, Bob is a reader.
//!     assignments.insert("alice".to_string(), vec!["admin".to_string()]);
//!     assignments.insert("bob".to_string(), vec!["reader".to_string()]);
//!
//!     // Permissions are directly granted to roles.
//!     permissions.insert(
//!         "admin".to_string(),
//!         vec!["users:write".to_string()],
//!     );
//!     permissions.insert(
//!         "reader".to_string(),
//!         vec!["users:read".to_string()],
//!     );
//!
//!     let store = InMemoryPolicyStore {
//!         roles,
//!         assignments,
//!         permissions,
//!     };
//!
//!     let alice_roles = store.get_roles_for(&"alice".to_string()).unwrap();
//!     assert_eq!(alice_roles.len(), 1);
//!     assert_eq!(alice_roles[0].id, "admin");
//!
//!     let bob_roles = store.get_roles_for(&"bob".to_string()).unwrap();
//!     assert_eq!(bob_roles.len(), 1);
//!     assert_eq!(bob_roles[0].id, "reader");
//!
//!     // Direct permissions only: inherited permissions are resolved
//!     // by the PDP when traversing the role hierarchy.
//!     assert_eq!(
//!         store.get_permissions_for(&"admin".to_string()).unwrap(),
//!         vec!["users:write".to_string()]
//!     );
//! }
//! ```
//!

use crate::PipError;

/// A role and its junior roles.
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
/// TODO: RbacProvider ?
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
