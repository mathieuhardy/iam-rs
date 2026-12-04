//! In-memory authorization engine implementations for testing.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::authz::{AccessRequest, Authorizer, Decision};
use crate::error::IamError;

// ---------------------------------------------------------------------------
// MemoryRbacEngine
// ---------------------------------------------------------------------------

/// In-memory RBAC engine.
///
/// Maintains three maps:
/// - `user_roles`: principal id → set of role ids
/// - `role_permissions`: role id → set of permissions
/// - `role_parents`: role id → set of parent role ids
///
/// This engine spells a permission `"resource:action"` and recognises the
/// wildcards `"*:action"`, `"resource:*"` and `"*:*"`. That is this backend's
/// own convention, not a rule of `iam-pdp`: `iam_pip::rbac::PolicyStore` leaves
/// `Permission` to the integrator.
///
/// Role inheritance: parents are declared with [`MemoryRbacEngine::set_parent`]
/// and resolved one level deep.
#[derive(Debug, Default)]
pub struct MemoryRbacEngine {
    /// principal id → roles
    user_roles: Mutex<HashMap<String, HashSet<String>>>,
    /// role id → permissions
    role_permissions: Mutex<HashMap<String, HashSet<String>>>,
    /// role id → parent role ids
    role_parents: Mutex<HashMap<String, HashSet<String>>>,
}

impl MemoryRbacEngine {
    /// Create an empty RBAC engine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Assign `role` to `principal`.
    pub fn assign_role(
        &self,
        principal_id: impl Into<String>,
        role: impl Into<String>,
    ) -> Result<(), IamError> {
        let mut guard = self
            .user_roles
            .lock()
            .map_err(|_| IamError::Internal("user_roles lock poisoned".into()))?;
        guard
            .entry(principal_id.into())
            .or_default()
            .insert(role.into());
        Ok(())
    }

    /// Grant `permission` to `role`.
    pub fn add_permission(
        &self,
        role: impl Into<String>,
        permission: impl Into<String>,
    ) -> Result<(), IamError> {
        let mut guard = self
            .role_permissions
            .lock()
            .map_err(|_| IamError::Internal("role_permissions lock poisoned".into()))?;
        guard
            .entry(role.into())
            .or_default()
            .insert(permission.into());
        Ok(())
    }

    /// Set `child_role` to inherit permissions from `parent_role`.
    pub fn set_parent(
        &self,
        child_role: impl Into<String>,
        parent_role: impl Into<String>,
    ) -> Result<(), IamError> {
        let mut guard = self
            .role_parents
            .lock()
            .map_err(|_| IamError::Internal("role_parents lock poisoned".into()))?;
        guard
            .entry(child_role.into())
            .or_default()
            .insert(parent_role.into());
        Ok(())
    }

    /// Return `true` if `principal_id` has `permission` through any of their roles
    /// (including one level of role inheritance).
    pub fn has_permission(&self, principal_id: &str, permission: &str) -> Result<bool, IamError> {
        let user_roles = self
            .user_roles
            .lock()
            .map_err(|_| IamError::Internal("user_roles lock poisoned".into()))?;
        let role_permissions = self
            .role_permissions
            .lock()
            .map_err(|_| IamError::Internal("role_permissions lock poisoned".into()))?;
        let role_parents = self
            .role_parents
            .lock()
            .map_err(|_| IamError::Internal("role_parents lock poisoned".into()))?;

        let roles = match user_roles.get(principal_id) {
            Some(r) => r,
            None => return Ok(false),
        };

        for role in roles {
            // Direct permissions.
            if let Some(perms) = role_permissions.get(role)
                && perms.contains(permission)
            {
                return Ok(true);
            }
            // Inherited permissions (one level of parent traversal).
            if let Some(parents) = role_parents.get(role) {
                for parent in parents {
                    if let Some(parent_perms) = role_permissions.get(parent)
                        && parent_perms.contains(permission)
                    {
                        return Ok(true);
                    }
                }
            }
        }

        Ok(false)
    }
}

impl Authorizer for MemoryRbacEngine {
    fn authorize(&self, request: &AccessRequest) -> Decision {
        let permission = format!("{}:{}", request.resource, request.action);
        // Also check wildcard `*:action` and `resource:*`.
        let wildcard_resource = format!("*:{}", request.action);
        let wildcard_action = format!("{}:*", request.resource);

        for perm in &[&permission, &wildcard_resource, &wildcard_action, "*:*"] {
            match self.has_permission(&request.subject.id, perm) {
                Ok(true) => {
                    return Decision::allow_with_reason(format!("RBAC: role grants '{perm}'"));
                }
                Ok(false) => {}
                Err(e) => return Decision::deny_with_reason(format!("RBAC error: {e}")),
            }
        }

        Decision::deny_with_reason(format!(
            "RBAC: '{}' has no role granting '{permission}'",
            request.subject.id
        ))
    }
}

// ---------------------------------------------------------------------------
// MemoryAbacEngine
// ---------------------------------------------------------------------------

/// A trivial in-memory ABAC engine that always denies (no policies loaded).
///
/// For testing, inject policies directly or use [`MemoryRbacEngine`] instead.
#[derive(Debug, Default)]
pub struct MemoryAbacEngine;

impl Authorizer for MemoryAbacEngine {
    fn authorize(&self, _request: &AccessRequest) -> Decision {
        Decision::deny_with_reason("MemoryAbacEngine: no ABAC policies configured")
    }
}

// ---------------------------------------------------------------------------
// Relationship store
// ---------------------------------------------------------------------------

// The in-memory `RelationshipStore` lives in `iam-pip-memory`, next to the
// other PIP backends, and is re-exported here so `iam-pdp`'s `memory` feature
// keeps offering it.
pub use iam_pip_memory::MemoryRelationshipStore;
