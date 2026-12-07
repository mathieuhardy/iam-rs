//! Conformance suite for [`PolicyStore`].

use std::fmt::Debug;

use iam_pip::rbac::PolicyStore;

/// Fixture data the suite seeds and asserts against.
///
/// The identifiers are the fixture's names; a backend whose id types are not
/// `String` maps each one to its own id through the harness methods.
/// Import these constants in your harness to stay in sync with the suite.
#[allow(missing_docs)]
pub mod fixture {
    pub const ALICE: &str = "alice";
    pub const NOBODY: &str = "nobody";

    pub const READER: &str = "reader";
    pub const EDITOR: &str = "editor";
    pub const MISSING_ROLE: &str = "missing-role";

    pub const READ_PERMISSION: &str = "documents:read";
    pub const WRITE_PERMISSION: &str = "documents:write";

    pub const EDITOR_DESCRIPTION: &str = "desc-editor";
}

/// The subject id type of a harness's store.
pub type HarnessSubjectId<H> = <<H as PolicyStoreHarness>::Store as PolicyStore>::SubjectId;

/// The role id type of a harness's store.
pub type HarnessRoleId<H> = <<H as PolicyStoreHarness>::Store as PolicyStore>::RoleId;

/// The permission type of a harness's store.
pub type HarnessPermission<H> = <<H as PolicyStoreHarness>::Store as PolicyStore>::Permission;

/// Builds a [`PolicyStore`] seeded with the suite's fixture.
///
/// The fixture is:
///
/// | Subject   | Direct roles | Parents |
/// |-----------|--------------|---------|
/// | [`Self::alice`] | [`Self::editor`] | [`Self::reader`] |
///
/// | Role | Direct permissions | Parents |
/// |------|--------------------|---------|
/// | [`Self::editor`] | [`Self::write_permission`] | [`Self::reader`] |
/// | [`Self::reader`] | [`Self::read_permission`]  | — |
///
/// [`Self::nobody`] is a subject the store does not know.
/// [`Self::missing_role`] is a role the store does not know.
pub trait PolicyStoreHarness {
    /// The store under test.
    type Store: PolicyStore;

    /// A store filled with the fixture above.
    fn store() -> Self::Store;

    /// The fixture's `alice` subject, in the store's own id type.
    fn alice() -> HarnessSubjectId<Self>;

    /// A subject absent from the fixture, in the store's own id type.
    fn nobody() -> HarnessSubjectId<Self>;

    /// The fixture's `reader` role, in the store's own id type.
    fn reader() -> HarnessRoleId<Self>;

    /// The fixture's `editor` role, in the store's own id type.
    fn editor() -> HarnessRoleId<Self>;

    /// A role absent from the fixture, in the store's own id type.
    fn missing_role() -> HarnessRoleId<Self>;

    /// The fixture's `documents:read` permission, in the store's own type.
    fn read_permission() -> HarnessPermission<Self>;

    /// The fixture's `documents:write` permission, in the store's own type.
    fn write_permission() -> HarnessPermission<Self>;
}

/// Run the suite against `H`'s store.
///
/// # Panics
///
/// Panics on the first promise the store fails to keep.
pub fn run<H: PolicyStoreHarness>()
where
    HarnessRoleId<H>: PartialEq + Debug,
    HarnessPermission<H>: PartialEq + Debug,
{
    let store = H::store();

    known_subject_reports_direct_roles::<H>(&store);
    unknown_subject_holds_no_role::<H>(&store);
    role_grants_only_direct_permissions::<H>(&store);
    known_role_is_found_by_id::<H>(&store);
    unassigned_role_is_found_by_id::<H>(&store);
    unknown_role_is_not_found::<H>(&store);
}

/// `alice` holds exactly one direct role, `editor`, reported with its
/// description and its junior roles.
fn known_subject_reports_direct_roles<H: PolicyStoreHarness>(store: &H::Store)
where
    HarnessRoleId<H>: PartialEq + Debug,
{
    let roles = store
        .get_roles_for(&H::alice())
        .expect("get_roles_for on a known subject must succeed");

    assert_eq!(roles.len(), 1, "alice holds exactly one direct role");
    assert_eq!(roles[0].id, H::editor(), "alice's direct role is `editor`");
    assert_eq!(
        roles[0].description,
        Some(fixture::EDITOR_DESCRIPTION.to_string()),
        "alice's description is set"
    );
    assert_eq!(
        roles[0].junior_roles,
        vec![H::reader()],
        "a role reports its junior roles"
    );
}

/// An unknown subject yields an empty vector, not an error.
fn unknown_subject_holds_no_role<H: PolicyStoreHarness>(store: &H::Store) {
    let roles = store
        .get_roles_for(&H::nobody())
        .expect("an unknown subject yields an empty vector, not an error");
    assert!(roles.is_empty(), "an unknown subject holds no role");
}

/// Each role grants exactly its direct permissions: `editor` does not report
/// the permission it inherits from `reader`, the PDP resolves inheritance.
fn role_grants_only_direct_permissions<H: PolicyStoreHarness>(store: &H::Store)
where
    HarnessPermission<H>: PartialEq + Debug,
{
    let reader_perms = store
        .get_permissions_for(&H::reader())
        .expect("get_permissions_for on a known role must succeed");
    assert_eq!(
        reader_perms,
        vec![H::read_permission()],
        "`reader` grants exactly its direct permission"
    );

    let editor_perms = store
        .get_permissions_for(&H::editor())
        .expect("get_permissions_for on a known role must succeed");
    assert_eq!(
        editor_perms,
        vec![H::write_permission()],
        "`editor` grants exactly its direct permission"
    );
}

/// `get_role(editor)` returns the stored role with its junior roles, so the
/// PDP can traverse the hierarchy.
fn known_role_is_found_by_id<H: PolicyStoreHarness>(store: &H::Store)
where
    HarnessRoleId<H>: PartialEq + Debug,
{
    let editor = store
        .get_role(&H::editor())
        .expect("get_role on a known role must succeed")
        .expect("`editor` exists in the fixture");
    assert_eq!(
        editor.id,
        H::editor(),
        "get_role returns the requested role"
    );
    assert_eq!(
        editor.junior_roles,
        vec![H::reader()],
        "`editor` has `reader` as its only junior role"
    );
}

/// `get_role(reader)` returns the role even though no subject holds it
/// directly: it is reached only through the hierarchy.
fn unassigned_role_is_found_by_id<H: PolicyStoreHarness>(store: &H::Store)
where
    HarnessRoleId<H>: PartialEq + Debug,
{
    let reader = store
        .get_role(&H::reader())
        .expect("get_role on a known role must succeed")
        .expect("`reader` exists in the fixture, though no subject holds it");
    assert_eq!(
        reader.id,
        H::reader(),
        "get_role returns the requested role"
    );
    assert!(
        reader.junior_roles.is_empty(),
        "`reader` has no junior role"
    );
}

/// An unknown role yields `Ok(None)`, not an error: the caller decides how to
/// handle a dangling reference.
fn unknown_role_is_not_found<H: PolicyStoreHarness>(store: &H::Store) {
    let missing = store
        .get_role(&H::missing_role())
        .expect("an unknown role yields `None`, not an error");
    assert!(missing.is_none(), "an unknown role is not found");
}
