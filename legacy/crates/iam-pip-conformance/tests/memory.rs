//! The conformance suites, replayed against `iam-pip-memory`.
//!
//! Nothing here implements a store: the backend lives in its own crate, and
//! the assertions live in the suites. This file only wires the two together,
//! which is exactly what a future SQL backend will do.

use iam_pip::AttributeValue;
use iam_pip::pbac::{Policy, PolicyEffect};
use iam_pip::rbac::Role;
use iam_pip::ssd::SsdConstraint;
use iam_pip_conformance::abac::fixture as abac_fixture;
use iam_pip_conformance::pbac::fixture as pbac_fixture;
use iam_pip_conformance::rbac::fixture as rbac_fixture;
use iam_pip_conformance::rebac::fixture as rebac_fixture;
use iam_pip_conformance::ssd::fixture as ssd_fixture;
use iam_pip_memory::{
    MemoryAttributeProvider, MemoryPolicyRepository, MemoryPolicyStore, MemoryRelationshipStore,
    MemorySsdStore,
};

// -----------------------------------------------------------------------------
// ABAC
// -----------------------------------------------------------------------------

struct AttributeProviderHarness;

impl iam_pip_conformance::abac::AttributeProviderHarness for AttributeProviderHarness {
    type Provider = MemoryAttributeProvider;

    fn provider() -> Self::Provider {
        let provider = MemoryAttributeProvider::new();

        provider.set(
            abac_fixture::ALICE,
            abac_fixture::DEPARTMENT_KEY,
            AttributeValue::String(abac_fixture::DEPARTMENT_VALUE.into()),
        );

        provider.set(
            abac_fixture::ALICE,
            abac_fixture::CLEARANCE_KEY,
            AttributeValue::Integer(abac_fixture::CLEARANCE_VALUE),
        );

        provider.declare(abac_fixture::GHOST);

        provider
    }

    fn alice() -> String {
        abac_fixture::ALICE.into()
    }

    fn ghost() -> String {
        abac_fixture::GHOST.into()
    }

    fn nobody() -> String {
        abac_fixture::NOBODY.into()
    }
}

#[test]
fn memory_attribute_provider_conforms() {
    iam_pip_conformance::abac::run::<AttributeProviderHarness>();
}

// -----------------------------------------------------------------------------
// PBAC
// -----------------------------------------------------------------------------

struct PolicyRepositoryHarness;

impl iam_pip_conformance::pbac::PolicyRepositoryHarness for PolicyRepositoryHarness {
    type Repository = MemoryPolicyRepository;

    fn repository() -> Self::Repository {
        let repo = MemoryPolicyRepository::new();

        let policies = [
            (
                pbac_fixture::DENY_ALL_WRITES_ID,
                pbac_fixture::ANY_RESOURCE,
                pbac_fixture::WRITE_ACTION,
                PolicyEffect::Deny,
            ),
            (
                pbac_fixture::ALLOW_DOC_READ_ID,
                pbac_fixture::DOC_RESOURCE,
                pbac_fixture::READ_ACTION,
                PolicyEffect::Allow,
            ),
            (
                pbac_fixture::ALLOW_ANY_READ_ID,
                pbac_fixture::ANY_RESOURCE,
                pbac_fixture::ANY_ACTION,
                PolicyEffect::Allow,
            ),
        ];

        for (id, resource, action, effect) in policies {
            repo.add(Policy {
                id: id.into(),
                description: None,
                resource: resource.into(),
                action: action.into(),
                effect,
            });
        }

        repo
    }

    fn allow_doc_read() -> String {
        pbac_fixture::ALLOW_DOC_READ_ID.into()
    }

    fn deny_all_writes() -> String {
        pbac_fixture::DENY_ALL_WRITES_ID.into()
    }

    fn allow_any_read() -> String {
        pbac_fixture::ALLOW_ANY_READ_ID.into()
    }

    fn doc_resource() -> String {
        pbac_fixture::DOC_RESOURCE.into()
    }

    fn missing_resource() -> String {
        pbac_fixture::MISSING_RESOURCE.into()
    }

    fn read_action() -> String {
        pbac_fixture::READ_ACTION.into()
    }

    fn write_action() -> String {
        pbac_fixture::WRITE_ACTION.into()
    }

    fn missing_action() -> String {
        pbac_fixture::MISSING_ACTION.into()
    }
}

#[test]
fn memory_policy_repository_conforms() {
    iam_pip_conformance::pbac::run::<PolicyRepositoryHarness>();
}

// -----------------------------------------------------------------------------
// RBAC
// -----------------------------------------------------------------------------

struct PolicyStoreHarness;

impl iam_pip_conformance::rbac::PolicyStoreHarness for PolicyStoreHarness {
    type Store = MemoryPolicyStore;

    fn store() -> Self::Store {
        let store = MemoryPolicyStore::new();

        store.assign_role(
            Self::alice(),
            Role {
                id: Self::editor(),
                description: Some(rbac_fixture::EDITOR_DESCRIPTION.to_string()),
                junior_roles: vec![Self::reader()],
            },
        );

        store.add_role(Role {
            id: Self::reader(),
            description: None,
            junior_roles: vec![],
        });

        store.grant(Self::reader(), Self::read_permission());
        store.grant(Self::editor(), Self::write_permission());

        store
    }

    fn reader() -> String {
        rbac_fixture::READER.into()
    }

    fn editor() -> String {
        rbac_fixture::EDITOR.into()
    }

    fn missing_role() -> String {
        rbac_fixture::MISSING_ROLE.into()
    }

    fn alice() -> String {
        rbac_fixture::ALICE.into()
    }

    fn nobody() -> String {
        rbac_fixture::NOBODY.into()
    }

    fn read_permission() -> String {
        rbac_fixture::READ_PERMISSION.into()
    }

    fn write_permission() -> String {
        rbac_fixture::WRITE_PERMISSION.into()
    }
}

#[test]
fn memory_policy_store_conforms() {
    iam_pip_conformance::rbac::run::<PolicyStoreHarness>();
}

// -----------------------------------------------------------------------------
// ReBAC
// -----------------------------------------------------------------------------

struct RelationshipStoreHarness;

impl iam_pip_conformance::rebac::RelationshipStoreHarness for RelationshipStoreHarness {
    type Store = MemoryRelationshipStore;

    fn store() -> Self::Store {
        let store = MemoryRelationshipStore::new();

        store.add(
            rebac_fixture::ALICE,
            rebac_fixture::OWNER,
            rebac_fixture::DOC_42,
        );

        store.add(
            rebac_fixture::ALICE,
            rebac_fixture::VIEWER,
            rebac_fixture::DOC_7,
        );

        store.add(
            rebac_fixture::BOB,
            rebac_fixture::VIEWER,
            rebac_fixture::DOC_42,
        );

        store
    }

    fn alice() -> String {
        rebac_fixture::ALICE.into()
    }

    fn bob() -> String {
        rebac_fixture::BOB.into()
    }

    fn carol() -> String {
        rebac_fixture::CAROL.into()
    }

    fn nobody() -> String {
        rebac_fixture::NOBODY.into()
    }

    fn owner() -> String {
        rebac_fixture::OWNER.into()
    }

    fn viewer() -> String {
        rebac_fixture::VIEWER.into()
    }

    fn editor() -> String {
        rebac_fixture::EDITOR.into()
    }

    fn doc_42() -> String {
        rebac_fixture::DOC_42.into()
    }

    fn doc_7() -> String {
        rebac_fixture::DOC_7.into()
    }
}

#[test]
fn memory_relationship_store_conforms() {
    iam_pip_conformance::rebac::run::<RelationshipStoreHarness>();
}

// -----------------------------------------------------------------------------
// SSD
// -----------------------------------------------------------------------------

struct SsdStoreHarness;

impl iam_pip_conformance::ssd::SsdStoreHarness for SsdStoreHarness {
    type Store = MemorySsdStore;

    fn store() -> Self::Store {
        let store = MemorySsdStore::new();

        store.add(SsdConstraint {
            id: ssd_fixture::AUDIT_CONSTRAINT.into(),
            roles: vec![Self::auditor(), Self::approver()],
            max: ssd_fixture::AUDIT_MAX,
        });

        store.add(SsdConstraint {
            id: ssd_fixture::PAYMENT_CONSTRAINT.into(),
            roles: vec![Self::approver(), Self::cashier()],
            max: ssd_fixture::PAYMENT_MAX,
        });

        store
    }

    fn auditor() -> String {
        ssd_fixture::AUDITOR.into()
    }

    fn approver() -> String {
        ssd_fixture::APPROVER.into()
    }

    fn cashier() -> String {
        ssd_fixture::CASHIER.into()
    }

    fn reader() -> String {
        ssd_fixture::READER.into()
    }
}

#[test]
fn memory_ssd_store_conforms() {
    iam_pip_conformance::ssd::run::<SsdStoreHarness>();
}
