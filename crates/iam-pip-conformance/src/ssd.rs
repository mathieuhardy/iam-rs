//! Conformance suite for [`SsdStore`].

use std::fmt::Debug;

use iam_pip::ssd::{SsdConstraint, SsdStore};

/// Fixture data the suite seeds and asserts against.
///
/// Import these constants in your harness to stay in sync with the suite.
#[allow(missing_docs)]
pub mod fixture {
    pub const AUDITOR: &str = "auditor";
    pub const APPROVER: &str = "approver";
    pub const CASHIER: &str = "cashier";
    pub const READER: &str = "reader";

    pub const AUDIT_CONSTRAINT: &str = "audit-vs-approve";
    pub const AUDIT_MAX: usize = 2;

    pub const PAYMENT_CONSTRAINT: &str = "payment-chain";
    pub const PAYMENT_MAX: usize = 2;
}

/// The role id type of a harness's store.
pub type HarnessRoleId<H> = <<H as SsdStoreHarness>::Store as SsdStore>::RoleId;

/// Builds an [`SsdStore`] seeded with the suite's fixture.
///
/// The fixture is:
///
/// | Constraint id | Roles | Max |
/// |---------------|-------|-----|
/// | `audit-vs-approve` | [`Self::auditor`], [`Self::approver`] | 2 |
/// | `payment-chain` | [`Self::approver`], [`Self::cashier`] | 2 |
///
/// [`Self::reader`] is a role no constraint mentions.
pub trait SsdStoreHarness {
    /// The store under test.
    type Store: SsdStore;

    /// A store filled with the fixture above.
    fn store() -> Self::Store;

    /// The fixture's `auditor` role, in the store's own id type.
    fn auditor() -> HarnessRoleId<Self>;

    /// The fixture's `approver` role, in the store's own id type.
    fn approver() -> HarnessRoleId<Self>;

    /// The fixture's `cashier` role, in the store's own id type.
    fn cashier() -> HarnessRoleId<Self>;

    /// A role no constraint mentions, in the store's own id type.
    fn reader() -> HarnessRoleId<Self>;
}

/// Constraint ids, sorted: the contract does not promise any order.
fn sorted_ids<RoleId>(constraints: &[SsdConstraint<RoleId>]) -> Vec<&str> {
    let mut ids: Vec<&str> = constraints.iter().map(|c| c.id.as_str()).collect();
    ids.sort_unstable();
    ids
}

/// Whether `actual` holds exactly the roles of `expected`, in any order.
fn same_roles<RoleId: PartialEq>(actual: &[RoleId], expected: &[RoleId]) -> bool {
    actual.len() == expected.len() && expected.iter().all(|role| actual.contains(role))
}

/// Run the suite against `H`'s store.
///
/// # Panics
///
/// Panics on the first promise the store fails to keep.
pub fn run<H: SsdStoreHarness>()
where
    HarnessRoleId<H>: PartialEq + Debug,
{
    let store = H::store();

    // All constraints
    let all = store
        .get_constraints()
        .expect("get_constraints must succeed");
    assert_eq!(
        sorted_ids(&all),
        vec![fixture::AUDIT_CONSTRAINT, fixture::PAYMENT_CONSTRAINT],
        "the store holds exactly the two fixture constraints"
    );

    let audit = all
        .iter()
        .find(|c| c.id == fixture::AUDIT_CONSTRAINT)
        .expect("`audit-vs-approve` is present");
    assert!(
        same_roles(&audit.roles, &[H::auditor(), H::approver()]),
        "`audit-vs-approve` reports its conflicting roles, got {:?}",
        audit.roles
    );
    assert_eq!(
        audit.max,
        fixture::AUDIT_MAX,
        "`audit-vs-approve` reports its bound"
    );

    // Constraints for a role in a single set
    let for_auditor = store
        .constraints_for(&H::auditor())
        .expect("constraints_for on a constrained role must succeed");
    assert_eq!(
        sorted_ids(&for_auditor),
        vec![fixture::AUDIT_CONSTRAINT],
        "`auditor` appears in `audit-vs-approve` only"
    );

    // Constraints for a role in several sets
    let for_approver = store
        .constraints_for(&H::approver())
        .expect("constraints_for on a constrained role must succeed");
    assert_eq!(
        sorted_ids(&for_approver),
        vec![fixture::AUDIT_CONSTRAINT, fixture::PAYMENT_CONSTRAINT],
        "`approver` appears in both constraints"
    );

    let payment = for_approver
        .iter()
        .find(|c| c.id == fixture::PAYMENT_CONSTRAINT)
        .expect("`payment-chain` is present");
    assert!(
        same_roles(&payment.roles, &[H::approver(), H::cashier()]),
        "`payment-chain` reports its conflicting roles, got {:?}",
        payment.roles
    );
    assert_eq!(
        payment.max,
        fixture::PAYMENT_MAX,
        "`payment-chain` reports its bound"
    );

    // Role no constraint mentions
    let for_reader = store
        .constraints_for(&H::reader())
        .expect("an unconstrained role yields an empty vector, not an error");
    assert!(for_reader.is_empty(), "`reader` is not constrained");
}
