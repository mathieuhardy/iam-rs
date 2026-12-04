//! Conformance suite for [`RelationshipStore`].

use iam_pip::rebac::{Relationship, RelationshipStore};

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
pub trait RelationshipStoreHarness {
    /// The store under test.
    type Store: RelationshipStore<Subject = String, Relation = String, Object = String>;

    /// A store filled with the fixture above.
    fn store() -> Self::Store;
}

/// Run the suite against `H`'s store.
///
/// # Panics
///
/// Panics on the first promise the store fails to keep.
pub fn run<H: RelationshipStoreHarness>() {
    let store = H::store();

    assert!(
        store
            .exists(&Relationship::new(
                fixture::ALICE,
                fixture::OWNER,
                fixture::DOC_42
            ))
            .expect("exists must succeed"),
        "a stored relationship exists"
    );

    assert!(
        !store
            .exists(&Relationship::new(
                fixture::ALICE,
                "editor",
                fixture::DOC_42
            ))
            .expect("exists must succeed"),
        "the relation is part of the key: same subject and object, other relation"
    );

    assert!(
        !store
            .exists(&Relationship::new(
                fixture::BOB,
                fixture::OWNER,
                fixture::DOC_42
            ))
            .expect("exists must succeed"),
        "the subject is part of the key: bob is viewer, not owner"
    );

    let pair = store
        .relationships_for_subject_object(&fixture::ALICE.to_string(), &fixture::DOC_42.to_string())
        .expect("relationships_for_subject_object must succeed");
    assert_eq!(pair.len(), 1, "alice holds one relation on doc:42");
    assert_eq!(pair[0].relation, fixture::OWNER);

    let objects = store
        .objects_for_subject_relation(&fixture::ALICE.to_string(), &fixture::VIEWER.to_string())
        .expect("objects_for_subject_relation must succeed");
    assert_eq!(
        objects,
        vec![fixture::DOC_7.to_string()],
        "alice views doc:7 only; her `owner` relationship must not leak in"
    );

    let subjects = store
        .subjects_for_object_relation(&fixture::DOC_42.to_string(), &fixture::VIEWER.to_string())
        .expect("subjects_for_object_relation must succeed");
    assert_eq!(
        subjects,
        vec![fixture::BOB.to_string()],
        "bob views doc:42; alice owns it and must not leak in"
    );

    let empty = store
        .relationships_for_subject_object(
            &fixture::NOBODY.to_string(),
            &fixture::DOC_42.to_string(),
        )
        .expect("an unknown subject is not an error");
    assert!(empty.is_empty(), "an unknown subject holds no relation");

    // `write` and `delete` are still on the trait; P1-D9 removes them in T7.
    let extra = Relationship::new(fixture::CAROL, fixture::VIEWER, fixture::DOC_42);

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
            .relationships_for_subject_object(
                &fixture::CAROL.to_string(),
                &fixture::DOC_42.to_string()
            )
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
