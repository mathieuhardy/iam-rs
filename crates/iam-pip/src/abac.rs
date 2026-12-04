//! Attribute-Based Access Control data contracts.

use crate::{Attributes, PipError};

/// Source of attributes for subjects, resources, or the environment.
pub trait AttributeProvider: Send + Sync {
    /// Unique identifier of an entity.
    type EntityId;

    /// All attributes known for the entity `entity_id`.
    ///
    /// Returns an empty map when the entity exists but has no attributes, and
    /// [`PipError::NotFound`] when the entity is unknown.
    fn get_attributes(&self, entity_id: &Self::EntityId) -> Result<Attributes, PipError>;
}
