//! Relationship-Based Access Control data contracts (Zanzibar-style).

use crate::PipError;

/// Name of a relation (e.g. `"owner"`, `"viewer"`).
pub type Relation = String;

/// A relationship `(subject, relation, object)`, e.g. `("alice", "owner", "doc:42")`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Relationship<Subject, Object> {
    /// The subject holding the relation.
    pub subject: Subject,

    /// The relation name.
    pub relation: Relation,

    /// The object the relation applies to.
    pub object: Object,
}

impl<Subject, Object> Relationship<Subject, Object> {
    /// Build a relationship.
    pub fn new(
        subject: impl Into<Subject>,
        relation: impl Into<Relation>,
        object: impl Into<Object>,
    ) -> Self {
        Self {
            subject: subject.into(),
            relation: relation.into(),
            object: object.into(),
        }
    }
}

/// A computed relation: `relation` holds if any relation in `union_of` holds
/// (e.g. `viewer = owner ∪ editor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    /// The computed relation.
    pub relation: Relation,

    /// Base relations whose union defines `relation`.
    pub union_of: Vec<Relation>,
}

/// The [`Relationship`] type a given [`RelationshipStore`] stores.
pub type StoredRelationship<S> =
    Relationship<<S as RelationshipStore>::Subject, <S as RelationshipStore>::Object>;

/// Storage for relationships.
pub trait RelationshipStore: Send + Sync {
    /// Subject custom type.
    type Subject;

    /// Object custom type.
    type Object;

    /// Whether `relationship` is stored.
    fn exists(&self, relationship: &StoredRelationship<Self>) -> Result<bool, PipError>;

    /// All relationships linking `subject` to `object`, whatever the relation.
    fn relationships_for_subject_object(
        &self,
        subject: &str,
        object: &str,
    ) -> Result<Vec<StoredRelationship<Self>>, PipError>;

    /// Objects on which `subject` holds `relation`.
    fn objects_for_subject_relation(
        &self,
        subject: &str,
        relation: &Relation,
    ) -> Result<Vec<String>, PipError>;

    /// Subjects holding `relation` on `object`.
    fn subjects_for_object_relation(
        &self,
        object: &str,
        relation: &Relation,
    ) -> Result<Vec<String>, PipError>;

    /// Store `relationship` (idempotent).
    fn write(&self, relationship: StoredRelationship<Self>) -> Result<(), PipError>;

    /// Remove `relationship` (no-op if absent).
    fn delete(&self, relationship: &StoredRelationship<Self>) -> Result<(), PipError>;
}
