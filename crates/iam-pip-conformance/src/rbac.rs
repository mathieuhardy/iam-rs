//! Conformance suite for [`PolicyStore`].

use std::fmt::Debug;

use iam_pip::rbac::PolicyStore;

/// Fixture data the suite seeds and asserts against.
///
/// Import these constants in your harness to stay in sync with the suite.
#[allow(missing_docs)]
pub mod fixture {
    pub const ALICE: &str = "alice";
    pub const NOBODY: &str = "nobody";

    pub const READER: &str = "reader";
    pub const EDITOR: &str = "editor";

    pub const READ_PERMISSION: &str = "documents:read";
    pub const WRITE_PERMISSION: &str = "documents:write";

    pub const EDITOR_DESCRIPTION: &str = "desc-editor";
}

/// The role id type of a harness's store.
pub type HarnessRoleId<H> = <<H as PolicyStoreHarness>::Store as PolicyStore>::RoleId;

/// Builds a [`PolicyStore`] seeded with the suite's fixture.
///
/// The fixture is:
///
/// | Principal | Direct roles | Parents |
/// |-----------|--------------|---------|
/// | `alice`   | [`Self::editor`] | [`Self::reader`] |
///
/// | Role | Direct permissions | Parents |
/// |------|--------------------|---------|
/// | [`Self::editor`] | `documents:write` | [`Self::reader`] |
/// | [`Self::reader`] | `documents:read`  | — |
pub trait PolicyStoreHarness {
    /// The store under test.
    type Store: PolicyStore<PrincipalId = String>;

    /// A store filled with the fixture above.
    fn store() -> Self::Store;

    /// The fixture's `reader` role, in the store's own id type.
    fn reader() -> HarnessRoleId<Self>;

    /// The fixture's `editor` role, in the store's own id type.
    fn editor() -> HarnessRoleId<Self>;
}

/// Run the suite against `H`'s store.
///
/// # Panics
///
/// Panics on the first promise the store fails to keep.
pub fn run<H: PolicyStoreHarness>()
where
    HarnessRoleId<H>: PartialEq + Debug,
    <<H as PolicyStoreHarness>::Store as PolicyStore>::Permission: PartialEq<String> + Debug,
{
    let store = H::store();

    // Existing principal
    let roles = store
        .get_roles_for(&fixture::ALICE.to_string())
        .expect("get_roles_for on a known principal must succeed");

    assert_eq!(roles.len(), 1, "alice holds exactly one direct role");
    assert_eq!(roles[0].id, H::editor(), "alice's direct role is `editor`");
    assert_eq!(
        roles[0].description,
        Some(fixture::EDITOR_DESCRIPTION.to_string()),
        "alice's description is set"
    );
    assert_eq!(
        roles[0].parent_roles,
        vec![H::reader()],
        "a role reports its direct parents"
    );

    // Missing principal
    let roles = store
        .get_roles_for(&fixture::NOBODY.to_string())
        .expect("an unknown principal yields an empty vector, not an error");
    assert!(roles.is_empty(), "an unknown principal holds no role");

    // Check permissions for RoleId
    let reader_perms = store
        .get_permissions_for(&H::reader())
        .expect("get_permissions_for on a known role must succeed");
    assert_eq!(
        reader_perms,
        vec![fixture::READ_PERMISSION.to_string()],
        "`reader` grants exactly its direct permission"
    );

    let editor_perms = store
        .get_permissions_for(&H::editor())
        .expect("get_permissions_for on a known role must succeed");
    assert_eq!(
        editor_perms,
        vec![fixture::WRITE_PERMISSION.to_string()],
        "`editor` grants exactly its direct permission"
    );
}
