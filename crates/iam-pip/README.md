# iam-pip — Policy Information Point contracts

`iam-pip` defines the boundary between a Policy Decision Point and the data it decides on. It is a
pure contract crate: traits, value types and one error type. No I/O, no backend, no async runtime.

It is part of the [`iam-rs`](../../README.md) workspace and is consumed by [`iam-pdp`](../iam-pdp).

## What it provides

**Crate root** — `AttributeValue`, `Attributes`, `EntityKind`, `PipError`. Shared by every module;
nothing to implement.

**`rbac`** — `PolicyStore`, `RoleHierarchy`, `Role`, `RoleId`, `Permission`.
Implement against your role and permission store.

**`abac`** — `AttributeProvider`.
Implement against your user directory, resource catalog or context source.

**`rebac`** — `RelationshipStore`, `Relationship`, `Relation`, `Rewrite`.
Implement against your relationship store (Zanzibar-style).

**`pbac`** — `PolicyRepository`, `Policy`, `PolicyEffect`.
Implement against your policy store.

All traits are synchronous and `Send + Sync`. Every fallible method returns `Result<_, PipError>`;
`iam-pdp` converts `PipError` into its own `IamError`.

## Example

```rust
use iam_pip::rbac::{Permission, PolicyStore, Role, RoleId};
use iam_pip::{EntityKind, PipError};

struct StaticStore;

impl PolicyStore for StaticStore {
    fn get_roles_for(&self, principal_id: &str) -> Result<Vec<Role>, PipError> {
        match principal_id {
            "alice" => Ok(vec![Role { id: "reader".into(), description: None, parent_roles: vec![] }]),
            _ => Ok(vec![]),
        }
    }

    fn get_permissions_for(&self, role_id: &RoleId) -> Result<Vec<Permission>, PipError> {
        match role_id.as_str() {
            "reader" => Ok(vec!["documents:read".into()]),
            _ => Err(PipError::not_found(EntityKind::Role, role_id)),
        }
    }
}
```

## Status

Phase P1 of the [roadmap](../../ROADMAP.md): the contracts exist and compile, but are not yet
stable. Expect breaking changes until `v0.1.0`.

## License

MIT
