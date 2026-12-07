//! Conformance suite for [`RelationshipStore`].

use std::fmt::Debug;

use iam_pip::rebac::{Relationship, RelationshipStore};

/// The subject type of a harness's store.
pub type HarnessSubject<H> = <<H as RelationshipStoreHarness>::Store as RelationshipStore>::Subject;

/// The relation type of a harness's store.
pub type HarnessRelation<H> =
    <<H as RelationshipStoreHarness>::Store as RelationshipStore>::Relation;

/// The object type of a harness's store.
pub type HarnessObject<H> = <<H as RelationshipStoreHarness>::Store as RelationshipStore>::Object;

/// Fixture data the suite seeds and asserts against.
///
/// Import these constants in your harness to stay in sync with the suite.
#[allow(missing_docs)]
pub mod fixture {
    pub const ALICE: &str = "alice";
    pub const BOB: &str = "bob";
    pub const NOBODY: &str = "nobody";
    pub const CAROL: &str = "carol";

    pub const OWNER: &str = "owner";
    pub const VIEWER: &str = "viewer";
    pub const EDITOR: &str = "editor";

    pub const DOC_42: &str = "doc:42";
    pub const DOC_7: &str = "doc:7";
}

/// Builds a [`RelationshipStore`] seeded with the suite's fixture.
///
/// The fixture holds exactly three relationships:
///
/// - `(alice, owner, doc:42)`
/// - `(alice, viewer, doc:7)`
/// - `(bob, viewer, doc:42)`
///
/// `carol`, `nobody` and the `editor` relation appear in no relationship.
pub trait RelationshipStoreHarness {
    /// The store under test.
    type Store: RelationshipStore;

    /// A store filled with the fixture above.
    fn store() -> Self::Store;

    /// The fixture's `alice` subject, in the store's own type.
    fn alice() -> HarnessSubject<Self>;

    /// The fixture's `bob` subject, in the store's own type.
    fn bob() -> HarnessSubject<Self>;

    /// The fixture's `carol` subject, in the store's own type.
    fn carol() -> HarnessSubject<Self>;

    /// A subject absent from the fixture, in the store's own type.
    fn nobody() -> HarnessSubject<Self>;

    /// The fixture's `owner` relation, in the store's own type.
    fn owner() -> HarnessRelation<Self>;

    /// The fixture's `viewer` relation, in the store's own type.
    fn viewer() -> HarnessRelation<Self>;

    /// The fixture's `editor` relation, in the store's own type.
    fn editor() -> HarnessRelation<Self>;

    /// The fixture's `doc:42` object, in the store's own type.
    fn doc_42() -> HarnessObject<Self>;

    /// The fixture's `doc:7` object, in the store's own type.
    fn doc_7() -> HarnessObject<Self>;
}

/// Run the suite against `H`'s store.
///
/// The write and delete case runs last: it adds a relationship and removes it
/// again, leaving the fixture as it found it.
///
/// # Panics
///
/// Panics on the first promise the store fails to keep.
pub fn run<H: RelationshipStoreHarness>()
where
    HarnessSubject<H>: Clone + PartialEq + Debug,
    HarnessRelation<H>: Clone + PartialEq + Debug,
    HarnessObject<H>: Clone + PartialEq + Debug,
{
    let store = H::store();

    stored_relationship_exists::<H>(&store);
    relation_and_subject_are_part_of_the_key::<H>(&store);
    subject_object_pair_reports_its_relations::<H>(&store);
    objects_for_subject_relation_ignore_other_relations::<H>(&store);
    subjects_for_object_relation_ignore_other_relations::<H>(&store);
    unknown_subject_holds_no_relation::<H>(&store);
    write_and_delete_are_idempotent::<H>(&store);
}

/// `(alice, owner, doc:42)` is in the fixture, so `exists` reports it.
fn stored_relationship_exists<H: RelationshipStoreHarness>(store: &H::Store) {
    assert!(
        store
            .exists(&Relationship::new(H::alice(), H::owner(), H::doc_42()))
            .expect("exists must succeed"),
        "a stored relationship exists"
    );
}

/// Changing only the relation, or only the subject, of a stored relationship
/// yields one that does not exist: both are part of the key.
fn relation_and_subject_are_part_of_the_key<H: RelationshipStoreHarness>(store: &H::Store) {
    assert!(
        !store
            .exists(&Relationship::new(H::alice(), H::editor(), H::doc_42()))
            .expect("exists must succeed"),
        "the relation is part of the key: same subject and object, other relation"
    );

    assert!(
        !store
            .exists(&Relationship::new(H::bob(), H::owner(), H::doc_42()))
            .expect("exists must succeed"),
        "the subject is part of the key: bob is viewer, not owner"
    );
}

/// `alice` holds exactly one relation on `doc:42`: `owner`.
fn subject_object_pair_reports_its_relations<H: RelationshipStoreHarness>(store: &H::Store)
where
    HarnessRelation<H>: PartialEq + Debug,
{
    let pair = store
        .relationships_for_subject_object(&H::alice(), &H::doc_42())
        .expect("relationships_for_subject_object must succeed");
    assert_eq!(pair.len(), 1, "alice holds one relation on doc:42");
    assert_eq!(pair[0].relation, H::owner());
}

/// `alice` views `doc:7` only: her `owner` relationship on `doc:42` must not
/// leak into the `viewer` lookup.
fn objects_for_subject_relation_ignore_other_relations<H: RelationshipStoreHarness>(
    store: &H::Store,
) where
    HarnessObject<H>: PartialEq + Debug,
{
    let objects = store
        .objects_for_subject_relation(&H::alice(), &H::viewer())
        .expect("objects_for_subject_relation must succeed");
    assert_eq!(
        objects,
        vec![H::doc_7()],
        "alice views doc:7 only; her `owner` relationship must not leak in"
    );
}

/// `bob` is the only viewer of `doc:42`: `alice`, its owner, must not leak
/// into the `viewer` lookup.
fn subjects_for_object_relation_ignore_other_relations<H: RelationshipStoreHarness>(
    store: &H::Store,
) where
    HarnessSubject<H>: PartialEq + Debug,
{
    let subjects = store
        .subjects_for_object_relation(&H::doc_42(), &H::viewer())
        .expect("subjects_for_object_relation must succeed");
    assert_eq!(
        subjects,
        vec![H::bob()],
        "bob views doc:42; alice owns it and must not leak in"
    );
}

/// An unknown subject yields an empty vector, not an error.
fn unknown_subject_holds_no_relation<H: RelationshipStoreHarness>(store: &H::Store) {
    let empty = store
        .relationships_for_subject_object(&H::nobody(), &H::doc_42())
        .expect("an unknown subject is not an error");
    assert!(empty.is_empty(), "an unknown subject holds no relation");
}

/// A written relationship is readable, writing it twice stores it once, a
/// deleted one is gone, and deleting an absent one is a no-op.
///
/// `write` and `delete` are still on the trait; P1-D9 removes them in T7.
fn write_and_delete_are_idempotent<H: RelationshipStoreHarness>(store: &H::Store)
where
    HarnessSubject<H>: Clone,
    HarnessRelation<H>: Clone,
    HarnessObject<H>: Clone,
{
    let extra = Relationship::new(H::carol(), H::viewer(), H::doc_42());

    store.write(extra.clone()).expect("write must succeed");
    assert!(
        store.exists(&extra).expect("exists must succeed"),
        "a written relationship is readable"
    );

    store
        .write(extra.clone())
        .expect("write must be idempotent");
    assert_eq!(
        store
            .relationships_for_subject_object(&H::carol(), &H::doc_42())
            .expect("relationships_for_subject_object must succeed")
            .len(),
        1,
        "writing the same relationship twice stores it once"
    );

    store.delete(&extra).expect("delete must succeed");
    assert!(
        !store.exists(&extra).expect("exists must succeed"),
        "a deleted relationship is gone"
    );

    store
        .delete(&extra)
        .expect("deleting an absent relationship is a no-op, not an error");
}
