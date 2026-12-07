//! Conformance suite for [`PolicyRepository`].

use std::fmt::Debug;

use iam_pip::pbac::{PolicyEffect, PolicyRepository};

/// The policy id type of a harness's repository.
pub type HarnessPolicyId<H> =
    <<H as PolicyRepositoryHarness>::Repository as PolicyRepository>::PolicyId;

/// The resource type of a harness's repository.
pub type HarnessResource<H> =
    <<H as PolicyRepositoryHarness>::Repository as PolicyRepository>::Resource;

/// The action type of a harness's repository.
pub type HarnessAction<H> =
    <<H as PolicyRepositoryHarness>::Repository as PolicyRepository>::Action;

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
/// | [`Self::deny_all_writes`] | any resource | [`Self::write_action`] | Deny |
/// | [`Self::allow_doc_read`] | [`Self::doc_resource`] | [`Self::read_action`] | Allow |
/// | [`Self::allow_any_read`] | any resource | any action | Allow |
///
/// How a policy matches any resource or any action is the backend's business;
/// `iam-pip-memory` uses `*`. [`Self::missing_resource`] and
/// [`Self::missing_action`] are matched by no policy but the catch-all.
pub trait PolicyRepositoryHarness {
    /// The repository under test.
    type Repository: PolicyRepository;

    /// A repository filled with the fixture above.
    fn repository() -> Self::Repository;

    /// The fixture's `allow-doc-read` policy, in the repository's own id type.
    fn allow_doc_read() -> HarnessPolicyId<Self>;

    /// The fixture's `deny-all-writes` policy, in the repository's own id type.
    fn deny_all_writes() -> HarnessPolicyId<Self>;

    /// The fixture's `allow-any-read` policy, in the repository's own id type.
    fn allow_any_read() -> HarnessPolicyId<Self>;

    /// The fixture's `doc:42` resource, in the repository's own type.
    fn doc_resource() -> HarnessResource<Self>;

    /// A resource no specific policy targets (`doc:7`), in the repository's own type.
    fn missing_resource() -> HarnessResource<Self>;

    /// The fixture's `read` action, in the repository's own type.
    fn read_action() -> HarnessAction<Self>;

    /// The fixture's `write` action, in the repository's own type.
    fn write_action() -> HarnessAction<Self>;

    /// An action no specific policy targets (`incinerate`), in the repository's own type.
    fn missing_action() -> HarnessAction<Self>;
}

/// Run the suite against `H`'s repository.
///
/// # Panics
///
/// Panics on the first promise the repository fails to keep.
pub fn run<H: PolicyRepositoryHarness>()
where
    HarnessPolicyId<H>: PartialEq + Debug,
{
    let repo = H::repository();

    applicable_policies_follow_insertion_order::<H>(&repo);
    wildcards_match_every_resource_and_action::<H>(&repo);
    pinned_resource_does_not_match_another::<H>(&repo);
    unmatched_request_yields_only_catch_all::<H>(&repo);
}

/// Reading `doc:42` returns the exact-match policy, then the catch-all: the
/// returned order is the evaluation order, and it follows insertion order.
fn applicable_policies_follow_insertion_order<H: PolicyRepositoryHarness>(repo: &H::Repository)
where
    HarnessPolicyId<H>: PartialEq + Debug,
{
    let reads = repo
        .get_applicable(&H::doc_resource(), &H::read_action())
        .expect("get_applicable must succeed");

    let ids: Vec<_> = reads.into_iter().map(|p| p.id).collect();
    assert_eq!(
        ids,
        [
            H::allow_doc_read(), // exact match on (resource, action)
            H::allow_any_read()  // matches any resource and any action
        ],
        "returned order is the evaluation order, and it follows insertion order"
    );
}

/// Writing `doc:42` returns the any-resource deny policy, then the catch-all,
/// and the `Deny` effect survives storage.
fn wildcards_match_every_resource_and_action<H: PolicyRepositoryHarness>(repo: &H::Repository)
where
    HarnessPolicyId<H>: PartialEq + Debug,
{
    let writes = repo
        .get_applicable(&H::doc_resource(), &H::write_action())
        .expect("get_applicable must succeed");

    assert_eq!(
        writes[0].effect,
        PolicyEffect::Deny,
        "the effect survives storage"
    );

    let ids: Vec<_> = writes.into_iter().map(|p| p.id).collect();
    assert_eq!(
        ids,
        [
            H::deny_all_writes(), // matches on action only
            H::allow_any_read()   // matches any resource and any action
        ],
        "an any-resource policy matches every resource, an any-action one every action"
    );
}

/// A policy pinned to `doc:42` does not apply to `doc:7`: only the catch-all
/// does.
fn pinned_resource_does_not_match_another<H: PolicyRepositoryHarness>(repo: &H::Repository)
where
    HarnessPolicyId<H>: PartialEq + Debug,
{
    let other = repo
        .get_applicable(&H::missing_resource(), &H::read_action())
        .expect("get_applicable must succeed");

    let ids: Vec<_> = other.into_iter().map(|p| p.id).collect();
    assert_eq!(
        ids,
        [
            H::allow_any_read() // matches any resource and any action
        ],
        "a policy pinned to doc:42 must not match doc:7"
    );
}

/// A request no specific policy targets is not an error: only the catch-all
/// applies.
fn unmatched_request_yields_only_catch_all<H: PolicyRepositoryHarness>(repo: &H::Repository)
where
    HarnessPolicyId<H>: PartialEq + Debug,
{
    let none = repo
        .get_applicable(&H::missing_resource(), &H::missing_action())
        .expect("an unmatched request is not an error");

    let ids: Vec<_> = none.into_iter().map(|p| p.id).collect();
    assert_eq!(
        ids,
        [
            H::allow_any_read() // matches any resource and any action
        ],
        "only the catch-all applies"
    );
}
