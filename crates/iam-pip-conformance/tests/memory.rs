//! The conformance suites, replayed against `iam-pip-memory`.
//!
//! Nothing here implements a store: the backend lives in its own crate, and
//! the assertions live in the suites. This file only wires the two together,
//! which is exactly what a future SQL backend will do.

use iam_pip::AttributeValue;
use iam_pip::pbac::{Policy, PolicyEffect};
use iam_pip::rbac::Role;
use iam_pip_conformance::abac::fixture as abac_fixture;
use iam_pip_conformance::pbac::fixture as pbac_fixture;
use iam_pip_conformance::rbac::fixture as rbac_fixture;
use iam_pip_conformance::rebac::fixture as rebac_fixture;
use iam_pip_memory::{
    MemoryAttributeProvider, MemoryPolicyRepository, MemoryPolicyStore, MemoryRelationshipStore,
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
            rbac_fixture::ALICE,
            Role {
                id: Self::editor(),
                description: Some(rbac_fixture::EDITOR_DESCRIPTION.to_string()),
                parent_roles: vec![Self::reader()],
            },
        );

        store.grant(Self::reader(), rbac_fixture::READ_PERMISSION);
        store.grant(Self::editor(), rbac_fixture::WRITE_PERMISSION);

        store
    }

    fn reader() -> String {
        rbac_fixture::READER.into()
    }

    fn editor() -> String {
        rbac_fixture::EDITOR.into()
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
}

#[test]
fn memory_relationship_store_conforms() {
    iam_pip_conformance::rebac::run::<RelationshipStoreHarness>();
}
