//! In-memory [`SsdStore`].

use std::sync::RwLock;

use iam_pip::PipError;
use iam_pip::ssd::{SsdConstraint, SsdStore};

type RoleId = String;

/// In-memory list of SSD constraints, returned in insertion order.
#[derive(Debug, Default)]
pub struct MemorySsdStore {
    constraints: RwLock<Vec<SsdConstraint<RoleId>>>,
}

impl MemorySsdStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `constraint` to the store.
    pub fn add(&self, constraint: SsdConstraint<RoleId>) {
        let mut guard = self.constraints.write().unwrap_or_else(|e| e.into_inner());
        guard.push(constraint);
    }
}

impl SsdStore for MemorySsdStore {
    type RoleId = RoleId;

    fn get_constraints(&self) -> Result<Vec<SsdConstraint<Self::RoleId>>, PipError> {
        let guard = self.constraints.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.clone())
    }

    fn constraints_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<SsdConstraint<Self::RoleId>>, PipError> {
        let guard = self.constraints.read().unwrap_or_else(|e| e.into_inner());

        Ok(guard
            .iter()
            .filter(|constraint| constraint.roles.contains(role_id))
            .cloned()
            .collect())
    }
}
