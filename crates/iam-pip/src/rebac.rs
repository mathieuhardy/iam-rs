//! Relationship-Based Access Control data contracts (Zanzibar-style).

use crate::PipError;

/// Name of a relation (e.g. `"owner"`, `"viewer"`).
pub type Relation = String;

/// A relationship `(subject, relation, object)`, e.g. `("alice", "owner", "doc:42")`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelationTuple {
    /// The subject holding the relation.
    pub subject: String,
    /// The relation name.
    pub relation: Relation,
    /// The object the relation applies to.
    pub object: String,
}

impl RelationTuple {
    /// Build a tuple.
    pub fn new(
        subject: impl Into<String>,
        relation: impl Into<Relation>,
        object: impl Into<String>,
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

/// Storage for relation tuples.
pub trait RelationshipStore: Send + Sync {
    /// Whether `tuple` is stored.
    fn exists(&self, tuple: &RelationTuple) -> Result<bool, PipError>;

    /// All tuples linking `subject` to `object`, whatever the relation.
    fn tuples_for_subject_object(
        &self,
        subject: &str,
        object: &str,
    ) -> Result<Vec<RelationTuple>, PipError>;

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

    /// Store `tuple` (idempotent).
    fn write(&self, tuple: RelationTuple) -> Result<(), PipError>;

    /// Remove `tuple` (no-op if absent).
    fn delete(&self, tuple: &RelationTuple) -> Result<(), PipError>;
}
