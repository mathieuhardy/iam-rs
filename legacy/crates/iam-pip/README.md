# iam-pip — Policy Information Point contracts

`iam-pip` defines the boundary between a Policy Decision Point and the data it decides on. It is a
pure contract crate: traits, value types and one error type. No I/O, no backend, no async runtime.

It is part of the [`iam-rs`](../../README.md) workspace and is consumed by [`iam-pdp`](../iam-pdp).

## What it provides

**Crate root** — `AttributeValue`, `Attributes`, `EntityKind`, `PipError`. Shared by every module;
nothing to implement.

**`rbac`** — `PolicyStore`, `Role<RoleId>`.
Implement against your role and permission store.

**`ssd`** — `SsdStore`, `SsdConstraint<RoleId>`.
Implement against your Static Separation-of-Duty constraints (NIST RBAC2).

**`abac`** — `AttributeProvider`.
Implement against your user directory, resource catalog or context source.

**`rebac`** — `RelationshipStore`, `Relationship<Subject, Relation, Object>`,
`StoredRelationship`, `Rewrite<Relation>`.
Implement against your relationship store (Zanzibar-style).

**`pbac`** — `PolicyRepository`, `Policy<PolicyId, Resource, Action>`, `RepositoryPolicy`,
`PolicyEffect`.
Implement against your policy store.

All traits are synchronous and `Send + Sync`. Every fallible method returns `Result<_, PipError>`;
`iam-pdp` converts `PipError` into its own `IamError`.

### Identifiers are yours

Identifier types are **associated types on the traits**, not fixed aliases: `PolicyStore` declares
`SubjectId`, `RoleId` and `Permission`, `AttributeProvider` declares `EntityId`,
`RelationshipStore` declares `Subject`, `Relation` and `Object`, and `PolicyRepository` declares `PolicyId`,
`Resource` and `Action`. A store that keys roles by `Uuid` says so once, and `iam-pdp` follows.

The structs are generic over those types — `Role<RoleId>`,
`Relationship<Subject, Relation, Object>`, `Rewrite<Relation>`, `Policy<PolicyId, Resource, Action>`
— with no bounds on the declarations, nor on the associated types: each consumer bounds what it
uses. Two aliases save you
from spelling the parameters out: `StoredRelationship<S>` is the `Relationship` a given
`RelationshipStore` stores, and `RepositoryPolicy<R>` the `Policy` a given `PolicyRepository`
returns.

## Example

```rust
use iam_pip::rbac::{PolicyStore, Role};
use iam_pip::{EntityKind, PipError};

struct StaticStore;

impl PolicyStore for StaticStore {
    // This store keys everything by `String`; yours may use `Uuid`, `i64`, ...
    type SubjectId = String;
    type RoleId = String;
    type Permission = String;

    fn get_role(&self, role_id: &Self::RoleId) -> Result<Option<Role<Self::RoleId>>, PipError> {
        match role_id.as_str() {
            "reader" => Ok(Some(Role {
                id: "reader".into(),
                description: None,
                junior_roles: vec![],
            })),
            _ => Ok(None),
        }
    }

    fn get_roles_for(
        &self,
        subject_id: &Self::SubjectId,
    ) -> Result<Vec<Role<Self::RoleId>>, PipError> {
        match subject_id.as_str() {
            "alice" => Ok(vec![Role {
                id: "reader".into(),
                description: None,
                junior_roles: vec![],
            }]),
            _ => Ok(vec![]),
        }
    }

    fn get_permissions_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<Self::Permission>, PipError> {
        match role_id.as_str() {
            "reader" => Ok(vec!["documents:read".into()]),
            _ => Err(PipError::not_found(EntityKind::Role, role_id.as_str())),
        }
    }
}
```

## Status

Phase P1 of the [roadmap](../../ROADMAP.md): the contracts exist and compile, but are not yet
stable. Expect breaking changes until `v0.1.0`.

## License

MIT
