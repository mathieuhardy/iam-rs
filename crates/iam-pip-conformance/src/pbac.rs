//! Conformance suite for [`PolicyRepository`].

use iam_pip::pbac::{PolicyEffect, PolicyRepository};

/// Fixture data the suite seeds and asserts against.
///
/// Import these constants in your harness to stay in sync with the suite.
#[allow(missing_docs)]
pub mod fixture {
    pub const ALLOW_DOC_READ_ID: &str = "allow-doc-read";
    pub const DENY_ALL_WRITES_ID: &str = "deny-all-writes";
    pub const ALLOW_ANY_READ_ID: &str = "allow-any-read";

    pub const ANY_RESOURCE: &str = "*";
    pub const DOC_RESOURCE: &str = "doc:42";
    pub const MISSING_RESOURCE: &str = "doc:7";

    pub const ANY_ACTION: &str = "*";
    pub const READ_ACTION: &str = "read";
    pub const WRITE_ACTION: &str = "write";
    pub const MISSING_ACTION: &str = "incinerate";
}

/// Builds a [`PolicyRepository`] seeded with the suite's fixture.
///
/// The fixture holds three policies, inserted in this order:
///
/// | id | resource | action | effect |
/// |----|----------|--------|--------|
/// | `deny-all-writes` | `*` | `write` | Deny |
/// | `allow-doc-read` | `doc:42` | `read` | Allow |
/// | `allow-any-read` | `*` | `*` | Allow |
pub trait PolicyRepositoryHarness {
    /// The repository under test.
    type Repository: PolicyRepository<PolicyId = String, Resource = String, Action = String>;

    /// A repository filled with the fixture above.
    fn repository() -> Self::Repository;
}

/// Run the suite against `H`'s repository.
///
/// # Panics
///
/// Panics on the first promise the repository fails to keep.
pub fn run<H: PolicyRepositoryHarness>() {
    let repo = H::repository();

    // Check READ access
    let reads = repo
        .get_applicable(
            &fixture::DOC_RESOURCE.to_string(),
            &fixture::READ_ACTION.to_string(),
        )
        .expect("get_applicable must succeed");

    let ids: Vec<&str> = reads.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            fixture::ALLOW_DOC_READ_ID, // exact match on (resource, action)
            fixture::ALLOW_ANY_READ_ID  // matches any resource and any action
        ],
        "returned order is the evaluation order, and it follows insertion order"
    );

    // Check WRITE access
    let writes = repo
        .get_applicable(
            &fixture::DOC_RESOURCE.to_string(),
            &fixture::WRITE_ACTION.to_string(),
        )
        .expect("get_applicable must succeed");

    let ids: Vec<&str> = writes.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            fixture::DENY_ALL_WRITES_ID, // matches on action only
            fixture::ALLOW_ANY_READ_ID   // matches any resource and any action
        ],
        "a `*` resource matches any resource, a `*` action matches any action"
    );
    assert_eq!(
        writes[0].effect,
        PolicyEffect::Deny,
        "the effect survives storage"
    );

    // Check resource mismatch
    let other = repo
        .get_applicable(
            &fixture::MISSING_RESOURCE.to_string(),
            &fixture::READ_ACTION.to_string(),
        )
        .expect("get_applicable must succeed");

    let ids: Vec<&str> = other.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            fixture::ALLOW_ANY_READ_ID // matches any resource and any action
        ],
        "a policy pinned to doc:42 must not match doc:7"
    );

    // Check unmatched action
    let none = repo
        .get_applicable(
            &fixture::MISSING_RESOURCE.to_string(),
            &fixture::MISSING_ACTION.to_string(),
        )
        .expect("an unmatched request ios not an error");

    let ids: Vec<&str> = none.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            fixture::ALLOW_ANY_READ_ID // matches any resource and any action
        ],
        "only the catch-all applies"
    );
}
