//! In-memory [`AttributeProvider`].

use std::collections::BTreeMap;
use std::sync::RwLock;

use iam_pip::abac::AttributeProvider;
use iam_pip::{AttributeValue, Attributes, EntityKind, PipError};

type EntityId = String;

/// In-memory attribute store, keyed by entity id.
///
/// One id space for every kind of entity, because that is what the contract
/// offers today: [`AttributeProvider::get_attributes`] takes an id and
/// nothing else, so `"alice"` the principal and `"alice"` the resource are
/// the same entry. P1-D8 adds an [`EntityKind`] to the lookup in T6; the key
/// becomes `(EntityKind, String)` then.
#[derive(Debug, Default)]
pub struct MemoryAttributeProvider {
    entities: RwLock<BTreeMap<EntityId, Attributes>>,
}

impl MemoryAttributeProvider {
    /// Create an empty provider.
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare an entity that carries no attribute.
    ///
    /// This is what separates "known but bare" from "unknown": the first
    /// yields an empty map, the second a [`PipError::NotFound`].
    pub fn declare(&self, id: impl Into<EntityId>) {
        let mut guard = self.entities.write().unwrap_or_else(|e| e.into_inner());
        guard.entry(id.into()).or_default();
    }

    /// Set one attribute, declaring the entity if it is not known yet.
    pub fn set(&self, id: impl Into<EntityId>, key: impl Into<String>, value: AttributeValue) {
        let mut guard = self.entities.write().unwrap_or_else(|e| e.into_inner());

        guard
            .entry(id.into())
            .or_default()
            .insert(key.into(), value);
    }
}

impl AttributeProvider for MemoryAttributeProvider {
    type EntityId = EntityId;

    fn get_attributes(&self, entity_id: &Self::EntityId) -> Result<Attributes, PipError> {
        let guard = self.entities.read().unwrap_or_else(|e| e.into_inner());

        guard
            .get(entity_id)
            .cloned()
            .ok_or_else(|| PipError::not_found(EntityKind::Principal, entity_id))
    }
}
