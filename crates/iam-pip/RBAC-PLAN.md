# iam-pip RBAC — NIST coverage plan

This document maps the `iam-pip::rbac` contracts against the NIST RBAC standard
(ANSI/INCITS 359-2004) and lists the changes needed to cover it properly.

Reference: <https://csrc.nist.gov/projects/role-based-access-control>

---

## NIST RBAC levels

The standard defines four cumulative levels.

### RBAC0 — Core

The minimum viable model.

| NIST name | Meaning |
|-----------|---------|
| USERS | Subjects (humans, services, devices) |
| ROLES | Named collections of permissions |
| OPS | Operations (read, write, delete, …) |
| OBJ | Objects (resources, files, tables, …) |
| PRMS | Permissions = `OPS × OBJ` |
| UA ⊆ USERS × ROLES | User-Role Assignment |
| PA ⊆ ROLES × PRMS | Permission-Role Assignment |
| Sessions | A session activates a subset of a user's roles |

### RBAC1 — Hierarchical

Adds a partial order on ROLES:

```
RH ⊆ ROLES × ROLES
```

Written `r1 ≥ r2` ("r1 is senior to r2"): **the senior role r1 inherits all
permissions of the junior role r2**.

> ⚠️ This is the **opposite of OOP inheritance**.  
> In OOP the "parent class" is the base you inherit *from*, so "parent = senior".  
> In NIST, the "senior" is the one that *inherits*, and what it inherits from is the
> "junior" — which OOP would call the "child class".
>
> Concretely: if `admin ≥ user` then `admin` is senior (the NIST "parent") and
> `user` is junior (the NIST "junior"). The senior role gets the junior's permissions.

**General hierarchy**: a role may have multiple seniors and multiple juniors (DAG).  
**Restricted hierarchy**: each role has at most one senior (tree).

### RBAC2 — Constrained (Static Separation of Duty)

Adds SSD constraints over UA:

```
SSD ⊆ P(ROLES) × ℕ
```

Each SSD set is `(conflicting_roles, n)` where a user may hold at most `n − 1` roles
from `conflicting_roles`.  Typical value: `n = 2` (mutually exclusive pair).

Example: `({ auditor, approver }, 2)` — a user cannot hold both roles.

### RBAC3 — Symmetric

RBAC1 + RBAC2 combined.

Dynamic Separation of Duty (DSD) is part of RBAC2 in some readings but is a
**session-level** constraint (activation of roles, not assignment). DSD is out of
scope for the PIP because the PIP is stateless; session management lives in the PDP.

---

## Current `iam-pip::rbac` coverage

| NIST concept | Current Rust | Status |
|---|---|---|
| USERS | `PolicyStore::SubjectId` | ✅ |
| ROLES | `Role<RoleId>` | ✅ |
| PRMS | `PolicyStore::Permission` | ✅ |
| UA forward — user → roles | `get_roles_for(subject_id)` | ✅ |
| PA forward — role → perms | `get_permissions_for(role_id)` | ✅ |
| RH — direct junior roles stored on a role | `Role::junior_roles` | ✅ |
| RH — look up a role by id (needed for PDP traversal) | `get_role(role_id)` | ✅ |
| SSD constraints | `ssd::SsdStore` | ✅ |
| DSD constraints | — | out of scope (session-level) |
| UA inverse — role → users | — | out of scope for P1 |
| PA inverse — permission → roles | — | out of scope for P1 |

---

## Naming problem: `parent_roles` vs `child_roles`

The current field:

```rust
pub struct Role<RoleId> {
    /// Roles this role inherits permissions from (direct parents only).
    pub parent_roles: Vec<RoleId>,
}
```

If `admin.parent_roles = [user]`, the name reads "user is a parent of admin".

But in NIST: `admin ≥ user` ("admin is senior to user"). Admin is the **NIST parent**
(senior); user is the **NIST junior** (junior). The senior (`admin`) inherits the
permissions of the junior (`user`).

So `admin` holds a list of its **junior roles** — the ones it absorbs. Calling them
`parent_roles` is backwards. The correct name is `junior_roles`:

```rust
pub struct Role<RoleId> {
    /// Junior roles whose permissions this role inherits (direct RH edges).
    ///
    /// NIST RH notation: for each `r2` in `junior_roles`, `self ≥ r2`
    /// ("self is senior to r2"). The PDP traverses this list (BFS/DFS with
    /// cycle detection) to compute the full set of authorized permissions.
    pub junior_roles: Vec<RoleId>,
}
```

---

## Planned tasks

### T_rbac_rename — rename `PrincipalId` → `SubjectId`

The existing TODO comment in `rbac.rs`. "Principal" is overloaded (also used for the
entity struct in `iam-pdp`); "subject" matches NIST USERS and is the term used in
ABAC and ReBAC.

**Files**: `iam-pip/src/rbac.rs`, `iam-pip-memory/src/rbac.rs`,
`iam-pip-conformance/src/rbac.rs`, `iam-pdp/src/authz/rbac.rs`.

---

### T_rbac_junior_roles — rename `parent_roles` → `junior_roles`

As explained above.

**Files**: same as T_rbac_rename, plus `iam-pip-conformance/tests/memory.rs`.

---

### T_rbac_lexicon — NIST terminology in module doc

Add a module-level doc comment to `iam-pip/src/rbac.rs` with:

- the mapping table from NIST names to Rust types (reproduced from the
  "current coverage" table above),
- the ≥ notation and the paragraph explaining why senior inherits from junior,

---

### T_rbac_lookup — `get_role` on `PolicyStore`

The PDP (D2) needs to traverse the role hierarchy. It gets a list of `junior_roles`
(IDs only), but has no way to load those roles to find their own `junior_roles`.
Without a by-id lookup the PDP is stuck at a single level of inheritance.

Add to `PolicyStore`:

```rust
/// Look up a role by its id.
///
/// Returns `None` when no role with that id exists (not a [`PipError::NotFound`]:
/// a missing role during traversal is a data inconsistency, not a query failure,
/// so the caller decides how to handle it).
fn get_role(&self, role_id: &Self::RoleId) -> Result<Option<Role<Self::RoleId>>, PipError>;
```

**Memory backend** (`iam-pip-memory/src/rbac.rs`): add an internal
`roles: RwLock<HashMap<RoleId, Role<RoleId>>>` populated by `assign_role` (which
already receives the full `Role`). Look up from there.

**Conformance** (`iam-pip-conformance/src/rbac.rs`): add two assertions:
- `get_role(editor)` returns the stored editor role with correct `junior_roles`.
- `get_role(unknown_id)` returns `Ok(None)`.

---

### T_ssd — `SsdStore` trait (RBAC2)

New module `iam-pip/src/ssd.rs`.

```rust
use crate::PipError;

/// One Static Separation-of-Duty constraint.
///
/// A user may hold at most `max - 1` roles from `roles` simultaneously.
/// The common case is `max = 2` (a mutually exclusive pair).
///
/// NIST notation: `(conflicting_roles_set, n)` where n = `max`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsdConstraint<RoleId> {
    /// Unique identifier for this constraint.
    pub id: String,
    /// The set of conflicting roles.
    pub roles: Vec<RoleId>,
    /// Upper bound: a subject may hold at most `max - 1` roles from `roles`.
    pub max: usize,
}

/// Source of Static Separation-of-Duty (SSD) constraints.
///
/// The PDP calls [`constraints_for`] before assigning a new role to a subject
/// and rejects the assignment when the subject already holds `max` or more roles
/// from the same constraint set.
pub trait SsdStore: Send + Sync {
    /// Role identifier used by this store.
    type RoleId;

    /// All SSD constraints declared in this store.
    fn get_constraints(&self) -> Result<Vec<SsdConstraint<Self::RoleId>>, PipError>;

    /// SSD constraints that mention `role_id`.
    ///
    /// A subset of [`get_constraints`]; provided for efficiency so the PDP does
    /// not have to load all constraints when checking a single role.
    fn constraints_for(
        &self,
        role_id: &Self::RoleId,
    ) -> Result<Vec<SsdConstraint<Self::RoleId>>, PipError>;
}
```

**Memory backend** (`iam-pip-memory/src/ssd.rs`): `MemorySsdStore` backed by
`RwLock<Vec<SsdConstraint<String>>>` with an `add` inherent method.

**Conformance** (`iam-pip-conformance/src/ssd.rs`): fixture with two constraints,
assertions for `get_constraints` and `constraints_for` (found and not-found).

**Exports**: `iam-pip/src/lib.rs` gains `pub mod ssd;`.

### Conformance

Conformance crate `iam-pip-conformance` must be organized in module with unit tests as if
we have a test cases documentation. We can keep one file, with a run function, but we want
sub functions for each test performed with a doc comment that explain what's expected.

---

## Out of scope (P1)

| Item | Reason |
|---|---|
| DSD (dynamic SoD) | Session-level; PIP is stateless |
| `get_subjects_with_role(role)` | Useful for audit but no D2 engine needs it yet |
| `get_roles_with_permission(perm)` | Same |
| Sessions | PDP / runtime concept |
