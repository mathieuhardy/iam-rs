//! In-memory [`RelationshipStore`].

use std::sync::RwLock;

use iam_pip::PipError;
use iam_pip::rebac::{Relationship, RelationshipStore};

type Subject = String;
type Relation = String;
type Object = String;

/// In-memory relation relationship store.
///
/// Holds relationships in insertion order; lookups are linear scans, which is fine
/// for the sizes this backend is meant for.
#[derive(Debug, Default)]
pub struct MemoryRelationshipStore {
    relationships: RwLock<Vec<Relationship<Subject, Relation, Object>>>,
}

impl MemoryRelationshipStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a relationship. Storing the same relationship twice is a no-op.
    pub fn add(
        &self,
        subject: impl Into<String>,
        relation: impl Into<Relation>,
        object: impl Into<String>,
    ) {
        let mut guard = self
            .relationships
            .write()
            .unwrap_or_else(|e| e.into_inner());

        let relationship = Relationship::new(subject, relation, object);

        if !guard.contains(&relationship) {
            guard.push(relationship);
        }
    }

    /// Remove a relationship. Removing an absent relationship is a no-op.
    pub fn remove(&self, relationship: &Relationship<Subject, Relation, Object>) {
        let mut guard = self
            .relationships
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|t| t != relationship);
    }
}

impl RelationshipStore for MemoryRelationshipStore {
    type Subject = Subject;
    type Relation = Relation;
    type Object = Object;

    fn exists(
        &self,
        relationship: &Relationship<Self::Subject, Self::Relation, Self::Object>,
    ) -> Result<bool, PipError> {
        let guard = self.relationships.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.contains(relationship))
    }

    fn relationships_for_subject_object(
        &self,
        subject: &Self::Subject,
        object: &Self::Object,
    ) -> Result<Vec<Relationship<Self::Subject, Self::Relation, Self::Object>>, PipError> {
        let guard = self.relationships.read().unwrap_or_else(|e| e.into_inner());

        let relationships = guard
            .iter()
            .filter(|t| t.subject == *subject && t.object == *object)
            .cloned()
            .collect();

        Ok(relationships)
    }

    fn objects_for_subject_relation(
        &self,
        subject: &Self::Subject,
        relation: &Relation,
    ) -> Result<Vec<Self::Object>, PipError> {
        let guard = self.relationships.read().unwrap_or_else(|e| e.into_inner());

        let objects = guard
            .iter()
            .filter(|t| t.subject == *subject && &t.relation == relation)
            .map(|t| t.object.clone())
            .collect();

        Ok(objects)
    }

    fn subjects_for_object_relation(
        &self,
        object: &Self::Object,
        relation: &Relation,
    ) -> Result<Vec<Self::Subject>, PipError> {
        let guard = self.relationships.read().unwrap_or_else(|e| e.into_inner());

        let subjets = guard
            .iter()
            .filter(|t| t.object == *object && &t.relation == relation)
            .map(|t| t.subject.clone())
            .collect();

        Ok(subjets)
    }

    fn write(
        &self,
        relationship: Relationship<Self::Subject, Self::Relation, Self::Object>,
    ) -> Result<(), PipError> {
        self.add(
            relationship.subject,
            relationship.relation,
            relationship.object,
        );
        Ok(())
    }

    fn delete(
        &self,
        relationship: &Relationship<Self::Subject, Self::Relation, Self::Object>,
    ) -> Result<(), PipError> {
        self.remove(relationship);
        Ok(())
    }
}
