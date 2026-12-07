# iam-rs — Roadmap

This document is the authoritative delivery plan for the `iam-rs` workspace. It has one track per
crate: **P** phases for `iam-pip`, **D** phases for `iam-pdp`. Each phase has a clear objective, a
versioned deliverable, the modules and traits it touches, and an explicit success criterion.
Phases are sequential within a track; cross-track dependencies are stated with **Depends on**.

How to read it: the **Status at a glance** tables below say *where things stand*; the per-phase
sections that follow say *what has to be done*. Inside a phase, decisions and tasks are summarized
in a short table first, then each one is spelled out underneath.

Status legend: ✅ done · 🚧 in progress · ⬜ to do.

---

## Crates

- **`iam-pip`** — PIP contracts: traits and value types. Pure, with no dependency beyond
  `thiserror` and `chrono`.
- **`iam-pdp`** — PDP contracts and engines. Pure.
- **`iam-pip-memory`** — in-memory backend, one type per contract. Not pure, and deliberately so.
- **`iam-pip-conformance`** — the suite every backend must pass. Not published.

A future `iam-pip-postgres` slots in beside `iam-pip-memory` and implements the same harnesses, so
it inherits the conformance suite without writing a single assertion of its own.

---

## Delivery order

`iam-pip` comes first. Every `iam-pdp` authorization engine (D2) and the token and authentication
phases (D3, D4) consume PIP traits, so those contracts must stabilize before the PDP builds on them.
`iam-pip` is also small, which makes it the fastest crate to publish.

```
P0 ─► P1 ─────────► P2 ─────────────────────────────► P3
       │             │                                 │
D0 ─► D1 ─► D2 ─────►D3 ─► D4 ─► D5 ─► … ─► D10 ─────► D11 ─► D12
```

1. **P0** — workspace and `iam-pip` crate restored.
2. **P1** — stabilize authorization data contracts, add in-memory implementations and tests.
3. **D1, D2** — PDP core types and authorization engines on top of P1.
4. **P2** — identity and credential stores needed by D3/D4.
5. **D3 → D10** — as planned below.
6. **P3** alongside **D11** — async variants on both sides.

---

## Design principles

These apply to every crate in the workspace.

**Purity.** `iam-pip` and `iam-pdp` perform no I/O, system calls, or allocation beyond what `std`
requires for owned types. Every external concern (storage, network, clock) crosses the boundary
through a trait. Backend crates (`iam-pip-memory`, later `iam-pip-postgres`) sit on the far side of
that boundary and are exempt: implementing a contract is their whole purpose.

**Trait-driven.** There is exactly one way to plug in a capability: implement a trait. No
builder magic that bypasses the type system, no `Box<dyn Any>`, no stringly-typed registries.

**One-way dependencies.** `iam-pdp` depends on `iam-pip`, never the reverse. A type needed by both
lives in `iam-pip`.

**Multi-engine.** An application may run any number of `IamEngine` instances simultaneously, each
configured for a specific security domain (login, data, admin, service-to-service, etc.). There is
no process-global state.

**Assurance-aware.** Every authentication result carries an `AssuranceLevel` (IAL/AAL/FAL per
NIST SP 800-63). Every engine can declare a minimum assurance level and reject tokens that fall
below it before the authorizer is even consulted.

---

## Out of scope

The following will never be part of **`iam-pip` or `iam-pdp`**, regardless of demand. They may
live in a separate backend crate, which is not bound by the Purity principle:

- Concrete database drivers or ORM integration (amended: a backend crate such as
  `iam-pip-postgres` may carry one; `iam-pip` itself stays dependency-free)
- Concrete HTTP framework extractors (axum, actix-web, etc.)
- Built-in cryptographic primitive implementations
- JWT / PASETO parsing (users bring their own library)
- LDAP / Active Directory client code
- Key management or key rotation logic
- A network-level Policy Enforcement Point (the crates answer policy questions; they do not
  intercept connections)
- TLS termination

---

## Status at a glance

### Track P — `iam-pip`

| Phase | Version       | Status |
|-------|---------------|--------|
| [P0 — Workspace and crate restore](#p0--workspace-and-crate-restore) | (unreleased) | ✅ |
| [P1 — Authorization data contracts](#p1--authorization-data-contracts) | v0.1.0 | 🚧 |
| [P2 — Identity and credential stores](#p2--identity-and-credential-stores) | v0.2.0 | ⬜ |
| [P3 — Async](#p3--async) | v1.0.0-rc | ⬜ |

### Track D — `iam-pdp`

| Phase | Version       | Status |
|-------|---------------|--------|
| [D0 — Scaffold](#d0--scaffold) | (unreleased) | ✅ |
| [D1 — Core types](#d1--core-types) | v0.0.1 | ⬜ |
| [D2 — Authorization engines](#d2--authorization-engines) | v0.1.0 | ⬜ |
| [D3 — Token traits](#d3--token-traits) | v0.2.0 | ⬜ |
| [D4 — Authentication traits](#d4--authentication-traits) | v0.3.0 | ⬜ |
| [D5 — IamEngine](#d5--iamengine) | v0.4.0 | ⬜ |
| [D6 — SSO traits](#d6--sso-traits) | v0.5.0 | ⬜ |
| [D7 — Workload identity and PKI](#d7--workload-identity-and-pki-traits) | v0.6.0 | ⬜ |
| [D8 — Network authentication](#d8--network-authentication-traits) | v0.7.0 | ⬜ |
| [D9 — Crypto traits](#d9--crypto-traits) | v0.8.0 | ⬜ |
| [D10 — Alt. tokens and SCIM](#d10--alternative-tokens-and-identity-lifecycle) | v0.9.0 | ⬜ |
| [D11 — Async](#d11--async) | v1.0.0-rc | ⬜ |
| [D12 — v1.0.0](#d12--v100) | v1.0.0 | ⬜ |

---

## Track P — `iam-pip`

### P0 — Workspace and crate restore

**Status:** ✅ 2026-12-03

**Objective:** Make the workspace build. `iam-pdp` depended on a sibling `iam-pip` crate whose
sources were lost; the crate is rebuilt from how `iam-pdp` uses it.

**Deliverable:** Root virtual workspace (`crates/iam-pip`, `crates/iam-pdp`), shared
`[workspace.package]` and `[workspace.dependencies]`, `iam-pip` with `error`, `types`, `rbac`,
`abac`, `rebac`, `pbac` modules.

**Success criterion:** `cargo check --workspace --all-features` exits 0. Met.

---

### P1 — Authorization data contracts

**Version:** `iam-pip` v0.1.0

**Status:** 🚧 in progress — T0–T3, T5 and T9 delivered, T4 and T10 half delivered. Every decision
settled.

**Objective:** Freeze the traits the D2 engines consume. After v0.1.0, any breaking change requires
a minor bump (pre-1.0 semver).

**Success criterion:** Every trait has a `memory` implementation with tests; every public item is
documented and the README example runs as a doctest; `cargo clippy --workspace --all-features
-- -D warnings` and `cargo test --workspace --all-features` are clean on the declared MSRV;
`cargo publish --dry-run -p iam-pip` succeeds.

**Critical path:** decisions → T1 → T2/T3/T4 (parallel) → T5–T8 (parallel) → T9 → T10/T11 → T12.

#### Decisions at a glance

| ID | Decision | Status |
|----|----------|--------|
| [P1-D1](#p1-d1--msrv-and-no_std) | MSRV and `no_std` | ✅ |
| [P1-D2](#p1-d2--shape-of-piperrornotfound) | Shape of `PipError::NotFound` | ✅ |
| [P1-D3](#p1-d3--backenderror-and-the-error-chain) | `BackendError` and the error chain | ✅ |
| [P1-D4](#p1-d4--attributevalue-and-attributes) | `AttributeValue` and `Attributes` | ✅ |
| [P1-D5](#p1-d5--id-types) | ID types (`RoleId`, `Permission`, `Relation`) | ✅ |
| [P1-D6](#p1-d6--trait-conventions) | Trait conventions | ✅ |
| [P1-D7](#p1-d7--rbac-role-hierarchy) | RBAC role hierarchy | ✅ |
| [P1-D8](#p1-d8--abac-entity-id-space) | ABAC entity ID space | ✅ |
| [P1-D9](#p1-d9--rebac-write-methods) | ReBAC write methods | ✅ |
| [P1-D10](#p1-d10--where-rewrite-lives) | Where `Rewrite` lives | ✅ |
| [P1-D11](#p1-d11--rebac-userset-subjects) | ReBAC userset subjects | ✅ |
| [P1-D12](#p1-d12--pbac-resource-and-action-matching) | PBAC resource/action matching | ✅ |
| [P1-D13](#p1-d13--freezing-the-structs) | Freezing the structs | ✅ |
| [P1-D14](#p1-d14--name-and-scope-of-the-in-memory-backend) | Scope of the in-memory backend | ✅ |

#### Tasks at a glance

| ID | Task | Status |
|----|------|--------|
| [T0](#t0--ci-workflow) | CI workflow | ✅ |
| [T1](#t1--msrv-and-edition) | MSRV and edition | ✅ |
| [T2](#t2--piperror-and-entitykind) | `PipError` and `EntityKind` | ✅ |
| [T3](#t3--attributevalue-and-attributes) | `AttributeValue` and `Attributes` | ✅ |
| [T4](#t4--associated-id-types) | Associated ID types | 🚧 |
| [T5](#t5--rbac-drop-rolehierarchy) | RBAC: drop `RoleHierarchy` | ✅ |
| [T6](#t6--abac-entity-kinded-lookups) | ABAC: entity-kinded lookups | ⬜ |
| [T7](#t7--rebac-read-only-store) | ReBAC: read-only store, move `Rewrite` | ⬜ |
| [T8](#t8--pbac-superset-and-ordering) | PBAC: superset and ordering | ⬜ |
| [T9](#t9--iam-pip-memory-crate) | `iam-pip-memory` crate | ✅ |
| [T10](#t10--iam-pip-conformance-crate) | `iam-pip-conformance` crate | 🚧 |
| [T11](#t11--documentation-pass) | Documentation pass | ⬜ |
| [T12](#t12--release) | Release | ⬜ |

#### Decisions in detail

##### P1-D1 — MSRV and `no_std`

**Question.** `thiserror 2.0.21` needs Rust 1.77; with `default-features = false` it uses
`core::error::Error`, which needs Rust 1.81. The declared MSRV was 1.75.

**Options.**

- (a) `std`, MSRV 1.77.
- (b) `no_std` + `alloc`, MSRV 1.81.

**Decided:** `std`, MSRV 1.94, edition 2024.

**Blocks:** T1.

##### P1-D2 — Shape of `PipError::NotFound`

**Question.** `iam-pdp` maps every `NotFound` to `PrincipalNotFound`, even for a missing role or
policy.

**Options.**

- (a) Keep `NotFound(String)`.
- (b) `NotFound { entity: EntityKind, id: String }`.

**Decided:** (b), with `EntityKind = { Principal, Role, Policy, Resource }` — the minimum set that
serves both this decision and P1-D8.

**Blocks:** T2.

##### P1-D3 — `BackendError` and the error chain

**Question.** Should `PipError::BackendError` carry the backend's error as `source`?

**Options.**

- (a) `String` — keeps `Clone` and `PartialEq`.
- (b) `Box<dyn Error + Send + Sync>` — keeps the error chain, loses `Clone` and `PartialEq`.

**Decided:** (b). `IamError::BackendError` takes the same shape, so the chain is not flattened at
the crate boundary.

**Blocks:** T2.

##### P1-D4 — `AttributeValue` and `Attributes`

**Question.** Which variants does `AttributeValue` carry, and which map type backs `Attributes`?
Is there a `Float(f64)`? A timestamp variant? `HashMap` or `BTreeMap`?

**Decided:**

```rust
enum AttributeValue {
    Boolean, Date, DateTime, Float, Integer, List, Object, String, Time,
}
```

- `Attributes` becomes a `BTreeMap`, for deterministic iteration.
- Temporal values get their own variants — `chrono`'s `NaiveDate`, `DateTime<Utc>` and `NaiveTime`.
  This reverses the initial recommendation of encoding timestamps as `Integer`.
- `Object` makes the enum recursive.
- `Float` rules out ever deriving `Eq` or `Hash`, and `Equals` against NaN never matches.
- Consequence: `chrono` is a **public dependency** of `iam-pip`, so its next major release is a
  breaking change here.

**Blocks:** T3.

##### P1-D5 — ID types

**Question.** How are `RoleId`, `Permission` and `Relation` typed?

**Options.**

- (a) `String` aliases, as `iam-pdp`'s `SubjectId` does today.
- (b) Newtypes.
- (c) Associated types on the traits.

**Decided:** (c), with the parameter in two places.

The **trait decides** the type, because a given store has exactly one id type:

```rust
pub trait PolicyStore: Send + Sync {
    type RoleId;
}
```

A generic `trait PolicyStore<R, P>` would allow several impls per store, wreck inference, and
propagate `R` and `P` through `RbacEngine` into `IamEngine`.

The **struct carries** it, since a struct cannot hold an associated type at all:

```rust
pub struct Role<RoleId> { /* … */ }
```

- No bounds, neither on the associated types nor on the struct declarations — otherwise they
  propagate to every mention of `Role<R>` and can never be removed. Each consumer bounds what it
  uses: `RebacEngine` asks for `S::Relation: Clone + PartialEq`, not every store.
- Applies to every identifier: `SubjectId`, `RoleId`, `Permission` (`PolicyStore`), `EntityId`
  (`AttributeProvider`), `Subject`, `Relation`, `Object` (`RelationshipStore`), `PolicyId`,
  `Resource`, `Action` (`PolicyRepository`). The structs follow: `Role<RoleId>`,
  `Relationship<Subject, Relation, Object>`, `Rewrite<Relation>`,
  `Policy<PolicyId, Resource, Action>`.
- `iam-pdp` engines stay `<S: PolicyStore>` and refer to `S::RoleId`. `dyn` still works, by
  spelling the associated types out.

**Blocks:** T4.

##### P1-D6 — Trait conventions

**Question.** Four conventions to settle at once:

- IDs as `&str` everywhere — some methods took `&String`.
- Return `Vec`.
- All traits dyn-compatible.
- Blanket impls for `&T`, `Box<T>` and `Arc<T>`.

**Decided.**

- **IDs** — the `&str` sweep is moot since [P1-D5](#p1-d5--id-types): an identifier is an
  associated type, taken as `&Self::X` and returned as `Self::X`. No trait signature names a
  concrete id type (`&str`, `&String`, `String`).
- **Return `Vec`** — kept. An iterator would need `Box<dyn Iterator>` to stay dyn-compatible, for
  no gain while the traits are synchronous.
- **Dyn-compatible** — yes. No method is generic, so the only cost is spelling the associated types
  out: `dyn PolicyStore<SubjectId = Uuid, RoleId = Uuid, Permission = String>`. Pinned by a
  compile-time test per trait.
- **Blanket impls** — deferred to [D5](#d5--iamengine), out of P1. The motivation is sharing one
  store between several `IamEngine` instances; `IamEngine` does not exist yet and nothing in the
  workspace shares a store today. Adding impls later is backward compatible, so the v0.1.0 freeze
  does not close the door, whereas deciding now would reserve `&T`, `Box<T>` and `Arc<T>`
  permanently — an integrator could never write their own `impl PolicyStore for &MyStore` — for a
  need that is still hypothetical.

  Two notes carried to D5, so the question is not reopened from scratch:

  - `Arc<T>` does not inherit the impls of `T`. An alias `type SharedStore = Arc<MyStore>` does
    not satisfy `S: PolicyStore`; without the blanket impl every integrator writes a newtype and
    forwards each method by hand. `T: ?Sized` on the impls is what additionally makes
    `Box<dyn PolicyStore<…>>` implement `PolicyStore`, which is the only way the dyn-compatibility
    above buys anything for engines that take their store by value.
  - A `Store: Clone` bound on the engines is not a substitute. The engines never clone their store
    — cloning happens at the call site, before `new` — so the bound authorizes nothing and only
    excludes stores that are not `Clone`. And `Clone` does not mean shared: cloning a
    `RwLock`-backed store deep-copies it, leaving two engines whose state diverges silently.

**Blocks:** T4, D5.

##### P1-D7 — RBAC role hierarchy

**Question.** `Role::junior_roles` and the `RoleHierarchy` trait are two sources of truth for the
same thing.

**Options.**

- (a) Keep `junior_roles`, remove `RoleHierarchy`.
- (b) Remove `junior_roles`, keep `RoleHierarchy`.

**Decided:** (a). The store returns direct parents; the PDP does traversal and cycle detection.
The `RoleHierarchy` trait goes away.

**Blocks:** T5.

##### P1-D8 — ABAC entity ID space

**Question.** Subjects and resources share one ID space — `"alice"` can be both.

**Options.**

- (a) `get_attributes(id)`.
- (b) `get_attributes(kind: EntityKind, id)`.

**Decided:** (b), reusing the `EntityKind` landed in T2. Environment attributes stay in the request
context, not in the PIP.

**Blocks:** T6.

##### P1-D9 — ReBAC write methods

**Question.** `RelationshipStore::write` and `::delete` make the PIP a writer, but writing data is
the PAP's job.

**Options.**

- (a) Keep them in `RelationshipStore`.
- (b) Split into `RelationshipReader` + `RelationshipWriter`.
- (c) Read-only trait; writes stay out of `iam-pip` entirely.

**Decided:** (c). `RelationshipStore` is read-only, and the memory store fills itself through
inherent methods.

**Blocks:** T7.

##### P1-D10 — Where `Rewrite` lives

**Question.** `Rewrite` describes computed relations, which the PDP evaluates. It is schema, not
data.

**Options.**

- (a) Keep it in `iam-pip`.
- (b) Move it to `iam-pdp::authz::rebac`.

**Decided:** (b). `Rewrite` is schema, not data.

**Blocks:** T7.

##### P1-D11 — ReBAC userset subjects

**Question.** How are userset subjects such as `group:eng#member` typed?

**Options.**

- (a) The subject is an opaque string, with the convention documented.
- (b) A `Subject` enum, now.

**Decided:** (a) for P1 — the convention is documented, not typed. Revisit in D2.

**Blocks:** T7.

##### P1-D12 — PBAC resource and action matching

**Question.** Who decides whether a policy matches a `resource` and an `action`?

**Options.**

- (a) The repository returns exact matches.
- (b) The repository may return a superset; the PDP does the final matching.

**Decided:** (b). The repository may return a superset, the `*` wildcard semantics are owned by
`iam-pdp`, and the order the repository returns is the evaluation order.

**Blocks:** T8.

##### P1-D13 — Freezing the structs

**Question.** How are `Role`, `Policy` and `Relationship` frozen for v0.1.0, when D2 may still
need extra fields?

**Options.**

- (a) Public fields — adding one is a breaking change.
- (b) `#[non_exhaustive]` plus constructors.

**Decided:** a hybrid.

- Structs are `#[non_exhaustive]`, with `new()` and `with_*` constructors.
- Enums stay exhaustive, so `iam-pdp` gets a compile error when a variant is added. Adding a
  variant is a minor bump before 1.0.

**Blocks:** T2 through T8.

##### P1-D14 — Name and scope of the in-memory backend

**Question.** Does the in-memory backend live behind a feature or in its own crate?

**Options.**

- (a) A `memory` feature inside `iam-pip`.
- (b) A separate crate per backend.

**Decided:** (b), reversing the initial recommendation.

- One crate per backend: `iam-pip-memory`, later `iam-pip-postgres`. `iam-pip` keeps zero
  dependencies, so the Purity principle survives the first SQL driver.
- One type per contract, filled through inherent methods.
- `iam-pdp`'s `memory` feature pulls `dep:iam-pip-memory` and re-exports `MemoryRelationshipStore`.

**Blocks:** T9.

#### Tasks in detail

##### T0 — CI workflow

✅ Done. Also closes the remaining D0 item.

`.github/workflows/ci.yml`, on pull request and on push to `main`:

- `cargo fmt --check`
- `cargo clippy` with `-D warnings`
- `cargo nextest`, plus doctests
- `cargo doc` with warnings denied
- `cargo check` on the MSRV read from `Cargo.toml`

**Done when:** CI is green on `main`.

##### T1 — MSRV and edition

✅ Done. Applies [P1-D1](#p1-d1--msrv-and-no_std).

- `rust-version = 1.94`
- Edition 2024, so resolver 3
- `thiserror` with `std`

**Done when:** `cargo +<MSRV> check --workspace --all-features` passes.

##### T2 — `PipError` and `EntityKind`

✅ Done. Applies [P1-D2](#p1-d2--shape-of-piperrornotfound),
[P1-D3](#p1-d3--backenderror-and-the-error-chain) and
[P1-D13](#p1-d13--freezing-the-structs).

- Rework `PipError` and add `EntityKind`.
- Update `From<PipError> for IamError` in `iam-pdp` so each entity maps to its own variant
  (`RoleNotFound`, `PolicyNotFound`, …).
- Adds `IamError::ResourceNotFound`.

**Done when:** a unit test in `iam-pdp` covers every mapping.

##### T3 — `AttributeValue` and `Attributes`

✅ Done. Applies [P1-D4](#p1-d4--attributevalue-and-attributes) and
[P1-D13](#p1-d13--freezing-the-structs).

- Finalize the variants and the map type.
- Document the NaN rule for `Equals`, and that ordering conditions are integer-only — see
  [D2](#d2--authorization-engines).
- Note: nothing in `iam-pdp` matches on `AttributeValue` today, so "new match arms" proves nothing
  on its own.

**Done when:** a unit test builds every variant and reads it back through `Attributes`, and
`cargo check --workspace --all-features` is clean.

##### T4 — Associated ID types

🚧 In progress. Applies [P1-D5](#p1-d5--id-types) and [P1-D6](#p1-d6--trait-conventions).

- ✅ Associated ID types on the traits, unbounded.
- ✅ `Role`, `Relationship`, `Rewrite` and `Policy` become generic, with no bounds on the struct
  declarations.
- ✅ `RebacEngine`'s `Authorizer` impl is bounded to
  `S: RelationshipStore<Subject = SubjectId, Relation = String, Object = ResourceId>`, since
  `AccessRequest` carries `String`s and nothing can turn them into arbitrary store types. A store
  with other types keeps `check()` but gets no `Authorizer`, so it cannot go into a `CompositePdp`.
- ✅ `RoleHierarchy` is made generic here and removed in [T5](#t5--rbac-drop-rolehierarchy).
- ⬜ Compile-time test pinning each trait as `dyn Trait` with its associated types spelled out.

Blanket impls for `&T`, `Box<T>` and `Arc<T>` were part of this task and moved to
[D5](#d5--iamengine); see [P1-D6](#p1-d6--trait-conventions) for why.

**Done when:** `iam-pip` and `iam-pdp` compile, and a compile-time test pins each trait as
`dyn Trait` with its associated types spelled out.

**Depends on:** P1-D5.

##### T5 — RBAC: drop `RoleHierarchy`

✅ Done. Applies [P1-D7](#p1-d7--rbac-role-hierarchy).

- ✅ Remove the `RoleHierarchy` trait, along with its mentions in the `iam-pip` crate docs and
  README, `docs/architecture.md` and `docs/authz/rbac.md`.
- ✅ Document that `get_permissions_for` returns direct permissions only.
- ✅ Drop the `resource:action` convention: P1-D5 makes `Permission` the integrator's type, which
  cannot carry a string convention.

`IamEngine::check` was the one place where the library itself decoded the convention: it did
`permission.split_once(':')` and, when the string held no colon, fell back to the resource `"*"` —
a second and silent presupposition. It had no caller outside its own doc example, and without the
convention it reduced to `authorize(…).is_allowed()`, so it was removed rather than re-signed. The
matching deliverable is dropped from [D5](#d5--iamengine).

`MemoryRbacEngine::authorize` still joins `format!("{resource}:{action}")` and probes the wildcards
`*:action`, `resource:*` and `*:*`. That stays: spelling a permission is a backend's own business,
which is exactly what P1-D5 enables. Only the docs presenting it as a rule of `iam-pdp` were
reworded — including a claim in `memory/authz.rs` that role inheritance used a `parent:` prefix,
which no code ever implemented. [D2](#d2--authorization-engines) replaces this engine with
`memory::RbacAuthorizer` in any case.

**Also surfaced here.** [P1-D7](#p1-d7--rbac-role-hierarchy) states that the PDP does traversal and
cycle detection. `RbacEngine::has_permission` walks a single level of `junior_roles` with no cycle
detection, and its comment claims deep traversal is the implementation's job — the opposite of the
decision. Now that `RoleHierarchy` is gone, `junior_roles` is the only source of truth and nothing
implements the deep walk. Neither the success criterion below nor
[D2](#d2--authorization-engines) covers it. Unassigned. `PolicyStore::get_role` now lets the PDP
load a junior role by id, so the walk is no longer blocked on the PIP side.

**Done when:** `RbacEngine` in `iam-pdp` compiles against the new trait.

**Depends on:** T4, P1-D7.

##### T6 — ABAC: entity-kinded lookups

⬜ To do. Applies [P1-D8](#p1-d8--abac-entity-id-space).

- Add the `EntityKind` parameter to the lookup.
- Document `NotFound` versus an empty map.

**Done when:** the trait and its documentation are merged.

**Depends on:** T2, T4, P1-D8.

##### T7 — ReBAC: read-only store

⬜ To do. Applies [P1-D9](#p1-d9--rebac-write-methods),
[P1-D10](#p1-d10--where-rewrite-lives) and
[P1-D11](#p1-d11--rebac-userset-subjects).

- Remove `write` and `delete` from `RelationshipStore`.
- Move `Rewrite` to `iam-pdp::authz::rebac`.
- Document the `group:eng#member` userset convention.

**Done when:** `RebacEngine` compiles and `iam-pip` has no write methods left.

**Depends on:** T4, P1-D9 through P1-D11.

##### T8 — PBAC: superset and ordering

⬜ To do. Applies [P1-D12](#p1-d12--pbac-resource-and-action-matching).

- Document the superset semantics: the repository may return policies that do not match.
- Document the ordering: the order returned is the evaluation order. *(Already stated on
  `PolicyRepository::get_applicable`; the superset half is not.)*

**Done when:** `PbacEngine` compiles.

**Depends on:** T4, P1-D12.

##### T9 — `iam-pip-memory` crate

✅ Done. Applies [P1-D14](#p1-d14--name-and-scope-of-the-in-memory-backend).

- One `RwLock`-backed type per contract: `MemoryPolicyStore`, `MemorySsdStore`,
  `MemoryAttributeProvider`, `MemoryRelationshipStore`, `MemoryPolicyRepository`.
- Each is filled through inherent methods.
- `MemoryRelationshipStore` moved out of `iam-pdp`, whose `memory` feature now pulls
  `dep:iam-pip-memory` and re-exports it.
- **Pulled forward, ahead of T5–T8.** The stores will be rewritten as those tasks change the
  contracts. That is the price of having a real consumer of the API from now on.

**Done when:** no PIP store is left in `iam-pdp/src/memory`.

**Depends on:** P1-D14.

##### T10 — `iam-pip-conformance` crate

🚧 In progress.

Done:

- One suite per contract, each driven by a harness the backend implements, so every backend is held
  to the same promises.
- Replayed against `iam-pip-memory` in `crates/iam-pip-conformance/tests/memory.rs`.
- Harnesses generic over the store's id types: no `= String` constraint; each harness returns the
  fixture's identifiers in its own types (`alice()`, `reader()`, `doc_42()`, …), so a backend keyed
  by `Uuid` replays the same suites ([P1-D5](#p1-d5--id-types)).
- Each suite's `run` chains one private function per test case, whose doc comment states the
  expected behaviour, so the suite reads as test-case documentation.

Still open:

- The `FailingStore` half: each `iam-pdp` engine must turn a store error into `Deny` or `Err`.

**Done when:** conformance is green for every backend, `FailingStore` included.

**Depends on:** T9.

##### T11 — Documentation pass

⬜ To do.

- `#![deny(missing_docs)]`.
- A doc example per trait.
- `#![doc = include_str!("../README.md")]`, so the README example runs as a doctest.
- Update the code snippets in `docs/authz/{rbac,abac,rebac,pbac}.md` to the real `iam_pip` and
  `iam_pdp` paths.

**Done when:** `cargo test --doc` and `cargo doc` with warnings denied both pass.

**Depends on:** T5 through T9.

##### T12 — Release

⬜ To do.

- Put `version` back on the `iam-pip` workspace dependency — needed to publish `iam-pdp`.
- Check that the `iam-pip` name is free on crates.io.
- Add `CHANGELOG.md`.
- `cargo publish --dry-run -p iam-pip`.
- Tag `iam-pip-v0.1.0`.

**Done when:** the dry run passes. Publishing itself is a separate go/no-go.

**Depends on:** T0 through T11.

---

### P2 — Identity and credential stores

**Version:** `iam-pip` v0.2.0

**Status:** ⬜ to do.

**Depends on:** P1.

**Objective:** Add the data contracts the PDP needs to authenticate principals and manage tokens,
so D3 and D4 do not define their own storage traits.

**Scope:**

- **`PrincipalStore`** *(trait)* — look up a principal and its attributes by ID or login name.
- **`CredentialStore`** *(trait)* — stored verifiers: password hash, OTP secret, WebAuthn public
  key, trusted certificate fingerprint.
- **`RevocationStore`** *(trait)* — revoked token IDs, for D3's `TokenRevoker`.
- **`ApiKeyStore`** *(trait)* — API key hash to principal, for D3.
- **`memory` impls** *(structs)* — one per trait.

**Success criterion:** Each trait has a memory implementation and tests. D3 and D4 reference these
traits instead of declaring storage traits in `iam-pdp`.

---

### P3 — Async

**Version:** `iam-pip` v1.0.0-rc, released with D11

**Status:** ⬜ to do.

**Depends on:** P2.

**Objective:** `Async*` variants of every PIP trait behind an `async` feature, so backends using
`tokio` or `async-std` do not block the runtime.

**Success criterion:** `cargo test -p iam-pip --features async` passes; no async code in
non-async feature paths.

---

## Track D — `iam-pdp`

### D0 — Scaffold

**Status:** ✅ 2026-12-03 — moved to `crates/iam-pdp`; CI is tracked as P1-T0.

**Objective:** Establish the repository structure so all subsequent phases have a stable home.
No runtime logic is delivered in this phase.

**Deliverable:** Repository skeleton, no version published.

**Scope:**

- `Cargo.toml` with all feature flags declared — all off by default except `std`
- `README.md` and `ROADMAP.md`
- `docs/` directory with a placeholder file for each documentation topic
- `crates/iam-pdp/src/lib.rs` — empty, with `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`
- `crates/iam-pdp/src/` module stubs — empty `mod` declarations for every module introduced later
- `crates/iam-pdp/examples/` with at least one documented example stub
- CI pipeline: `cargo check --all-features`, `cargo clippy --all-features`, `cargo test`

**Success criterion:** `cargo check --all-features` exits 0 on a fresh clone with no additional
dependencies.

---

### D1 — Core types

**Version:** v0.0.1

**Status:** ⬜ to do.

**Objective:** Define the foundational types that every other phase depends on. These types must
be stable; breaking changes after this phase require a major version bump.

**Deliverable:** Published `v0.0.1` crate with `crates/iam-pdp/src/identity/`,
`crates/iam-pdp/src/assurance/`, `crates/iam-pdp/src/error/` and `crates/iam-pdp/src/audit/`.

**Modules and traits:**

- **`Principal`** *(struct)* — identifier: ID string, optional display name, optional tenant.
- **`Credential`** *(enum)* — `Password`, `ApiKey`, `Otp`, `WebAuthn`, `Certificate`,
  `BearerToken`.
- **`AuthContext`** *(struct)* — `principal`, `assurance`, `claims`, `authenticated_at`,
  `expires_at`.
- **`ClaimSet`** *(struct)* — typed key-value bag of identity claims.
- **`AssuranceLevel`** *(enum)* — `Ial1`/`Ial2`/`Ial3`, `Aal1`/`Aal2`/`Aal3`, `Fal1`/`Fal2`.
- **`IamError`** *(enum)* — exhaustive error taxonomy used by all traits.
- **`AuditEvent`** *(enum)* — one variant per security-relevant event.
- **`AuditSink`** *(trait)* — `fn record(&self, event: AuditEvent)`, fire-and-forget.

**Success criterion:** `cargo test` passes; every public item has a doc-comment; a documentation
example compiles for `Principal`, `Credential` and `AuthContext`.

---

### D2 — Authorization engines

**Version:** v0.1.0

**Status:** ⬜ to do.

**Depends on:** P1 — the RBAC/ABAC/ReBAC/PBAC engines consume `iam-pip` traits.

**Objective:** Deliver the authorization layer: trait definitions and four memory-backed
implementations covering the most common policy models.

**Inherited from P1-D4.** `Condition::GreaterThan` and `LessThan` carry a `threshold: i64`, so
`AttributeValue::Float`, `Date`, `DateTime` and `Time` can never satisfy an ordering condition, and
no compile error says so. All four are naturally ordered, and date ranges are a common ABAC rule
("valid between"), so the gap is wider than `Float` alone. Decide here whether the threshold widens
or ordering stays integer-only.

**Also inherited.** `iam_pdp::identity::Timestamp` is a `u64` of Unix seconds, while
`RequestContext::timestamp` feeds attribute maps that now have a `DateTime` variant. Pick one
encoding for request time.

**Deliverable:** `crates/iam-pdp/src/authz/` module tree; the `memory` feature enables
`memory::authz::*`.

**Modules and traits:**

- **`Authorizer`** *(trait)* — `fn authorize(&self, req: &AccessRequest) -> Decision`.
- **`AccessRequest`** *(struct)* — `subject`, `resource`, `action`, `context: RequestContext`.
- **`RequestContext`** *(struct)* — arbitrary attribute bag for ABAC/PBAC evaluation.
- **`Decision`** *(struct)* — `effect: Effect`, `reason: Option<String>`.
- **`Effect`** *(enum)* — `Allow`, `Deny`.
- **`PolicySet`** — dropped, replaced by `iam_pip::pbac::PolicyRepository`.
- **`memory::RbacAuthorizer`** *(struct)* — role-to-permission mapping, in memory.
- **`memory::AbacAuthorizer`** *(struct)* — attribute-based rules, in memory.
- **`memory::RebacAuthorizer`** *(struct)* — relationship graph, Zanzibar-style, in memory.
- **`memory::PbacAuthorizer`** *(struct)* — policy-document evaluation, in memory.
- **`CompositePdp`** *(struct)* — chains several `Authorizer` impls with a configurable strategy.

**Success criterion:** A 3 × 4 test matrix passes: three algorithms (allow, deny, abstain) across
four engine types (RBAC, ABAC, ReBAC, PBAC). `CompositePdp` tests cover the first-applicable and
unanimous-deny strategies.

---

### D3 — Token traits

**Version:** v0.2.0

**Status:** ⬜ to do.

**Depends on:** P2 — revocation and API key stores.

**Objective:** Define the token lifecycle traits and ship memory-backed implementations for
testing round-trips without a real JWT or crypto library.

**Deliverable:** `crates/iam-pdp/src/token/` module; the `memory` feature enables
`memory::token::*`.

**Modules and traits:**

- **`TokenIssuer`** *(trait)* — `fn issue(&self, ctx: &AuthContext) -> Result<IssuedToken,
  IamError>`.
- **`TokenValidator`** *(trait)* — `fn validate(&self, raw: &str) -> Result<AuthContext,
  IamError>`.
- **`TokenRevoker`** *(trait)* — `fn revoke(&self, token_id: &str) -> Result<(), IamError>`.
- **`IssuedToken`** *(struct)* — `raw`, `token_type`, `expires_at`.
- **`TokenType`** *(enum)* — `Jwt`, `Session`, `ApiKey`, `Opaque`.
- **`memory::MemoryTokenIssuer`** *(struct)* — issues random opaque tokens into a `HashMap`.
- **`memory::MemoryTokenValidator`** *(struct)* — validates against that same store.
- **`memory::MemoryApiKeyStore`** *(struct)* — simple API key registry.

**Success criterion:** The issue → validate round-trip passes for all three memory token types. A
revocation test confirms that a revoked token fails validation. All tests run without any crypto
dependency.

---

### D4 — Authentication traits

**Version:** v0.3.0

**Status:** ⬜ to do.

**Depends on:** P2 — credential store.

**Objective:** Define the authentication boundary trait and document the contract for every
supported credential type. Memory implementations cover all variants for testing.

**Deliverable:** `crates/iam-pdp/src/authn/` module; the `memory` feature enables
`memory::authn::*`.

**Modules and traits:**

- **`Authenticator`** *(trait)* — `fn authenticate(&self, cred: &Credential) ->
  Result<AuthContext, IamError>`.
- **`CredentialVerifier`** *(trait)* — per-type verifier, a composable alternative to a monolithic
  authenticator.
- **`RiskSignal`** *(struct)* — IP, device and behaviour signals for risk-based auth.
- **`RiskEvaluator`** *(trait)* — `fn evaluate(&self, signals: &RiskSignal) -> RiskScore`.
- **`memory::MemoryPasswordAuth`** *(struct)* — bcrypt-free hash comparison, for tests.
- **`memory::MemoryTotpAuth`** *(struct)* — deterministic TOTP on a fixed clock, for tests.
- **`memory::MemoryWebAuthnAuth`** *(struct)* — stub returning a fixed `AuthContext`.
- **`memory::MemoryCertAuth`** *(struct)* — validates against a list of trusted DER bytes.

**Success criterion:** Each `memory::*` authenticator has a positive and a negative test.
`RiskEvaluator` has a threshold test. Every variant of `Credential` is covered by at least one
test.

---

### D5 — IamEngine

**Version:** v0.4.0

**Status:** ⬜ to do.

**Objective:** Deliver the central integration point: `IamEngine` and its builder. This is the
primary API surface users interact with.

**Deliverable:** `crates/iam-pdp/src/engine/` module, and at least one complete working example
using the `memory` feature: `crates/iam-pdp/examples/basic-web-middleware.rs`.

**Modules and traits:**

- **`IamEngine`** *(struct)* — holds boxed trait objects, enforces assurance, routes calls.
- **`IamEngineBuilder`** *(struct)* — type-safe builder; a missing required trait is a compile
  error.
- **`IamEngine::login`** *(method)* — `(credential) -> Result<IssuedToken, IamError>`.
- **`IamEngine::authenticate`** *(method)* — `(token: &str) -> Result<AuthContext, IamError>`.
- **`IamEngine::authorize`** *(method)* — `(&ctx, resource, action) -> Decision`.
- **Assurance enforcement** *(logic)* — rejects an `AuthContext` below `min_assurance` before
  authorization runs.
- **Audit integration** *(logic)* — emits an `AuditEvent` to the registered `AuditSink` on every
  call.
- **Blanket impls** *(in `iam-pip`, minor bump)* — every `iam-pip` trait implemented for `&T`,
  `Box<T>` and `Arc<T>`, forwarding the associated types, with `T: ?Sized`. Deferred here from
  [P1-D6](#p1-d6--trait-conventions): this is the phase where one store first has to back several
  `IamEngine` instances without a wrapper. Extend the compile-time `dyn` test of
  [T4](#t4--associated-id-types) to cover the three wrappers. Scope the impls to the wrappers
  actually needed — `Arc<T>` alone may be enough.

**Success criterion:** `crates/iam-pdp/examples/basic-web-middleware.rs` compiles and runs with
`cargo run --example basic-web-middleware --features memory,web`. Integration tests cover login
failure, authentication failure (expired or invalid token), authorization denial, and assurance
rejection.

---

### D6 — SSO traits

**Version:** v0.5.0

**Status:** ⬜ to do.

**Objective:** Define the trait surface for delegated authentication flows. No protocol parsing;
the traits describe the exchange contracts only.

**Deliverable:** `crates/iam-pdp/src/sso/` module, behind `--features sso`.

**Modules and traits:**

- **`OAuth2Flow`** *(trait)* — authorization-code plus PKCE: `start_flow`, `exchange_code`.
- **`OidcProvider`** *(trait)* — `userinfo`, `jwks_uri`, `id_token_validate`.
- **`SamlIdp`** *(trait)* — `authn_request`, `validate_response`.
- **`AuthZenClient`** *(trait)* — the OpenID AuthZEN `access_evaluation` endpoint contract.
- **`SsoSession`** *(struct)* — common session envelope for all SSO flows.
- **`memory::MemoryOAuth2Flow`** *(struct)* — returns a fixed authorization URL and a fixed token.

**Success criterion:** Each trait has a memory stub and a round-trip test. No HTTP client
dependency appears in `crates/iam-pdp/src/sso/`.

---

### D7 — Workload identity and PKI traits

**Version:** v0.6.0

**Status:** ⬜ to do.

**Objective:** Define traits for machine and workload identity, certificate lifecycle, and the PKI
protocols used in zero-trust environments.

**Deliverable:** `crates/iam-pdp/src/pki/` module, behind `--features pki`.

**Modules and traits:**

- **`SpiffeValidator`** *(trait)* — validates SPIFFE SVIDs, X.509 or JWT.
- **`MtlsPolicy`** *(trait)* — `fn allow(&self, peer_cert: &[u8], resource: &str) -> Decision`.
- **`AcmeClient`** *(trait)* — order, finalize, download certificate; the RFC 8555 contract.
- **`CmpClient`** *(trait)* — CMP (RFC 4210) enrollment and renewal.
- **`EstClient`** *(trait)* — EST (RFC 7030) simple enroll and re-enroll.
- **`ScepClient`** *(trait)* — SCEP enrollment contract.
- **`CertStore`** *(trait)* — `fn get(&self, subject: &str) -> Option<Vec<u8>>`.

**Success criterion:** Each trait compiles with `--features pki`. Memory stubs exist for
`SpiffeValidator`, `MtlsPolicy` and `CertStore`. No X.509 parsing library is a mandatory
dependency.

---

### D8 — Network authentication traits

**Version:** v0.7.0

**Status:** ⬜ to do.

**Objective:** Define trait contracts for the network-layer authentication protocols used in
enterprise and campus environments.

**Deliverable:** `crates/iam-pdp/src/netauth/` module, behind `--features network-auth`.

**Modules and traits:**

- **`EapMethod`** *(trait)* — `fn process(&self, input: &[u8]) -> EapResponse`, covering TLS,
  TTLS, PEAP and FAST.
- **`RadiusHandler`** *(trait)* — `fn handle(&self, request: &RadiusPacket) -> RadiusPacket`.
- **`KerberosAuthenticator`** *(trait)* — `fn get_tgt(&self, principal: &str, password: &[u8]) ->
  Result<Ticket, IamError>`.
- **`EapResponse`** *(enum)* — `Challenge(Vec<u8>)`, `Success(AuthContext)`, `Failure(IamError)`.
- **`RadiusPacket`** *(struct)* — code, identifier, typed attributes.
- **`Ticket`** *(struct)* — opaque Kerberos ticket envelope.

**Success criterion:** Each trait compiles with `--features network-auth`. Memory stubs return
deterministic responses for `EapMethod` (single-round success) and `RadiusHandler`. No external
protocol library is a mandatory dependency.

---

### D9 — Crypto traits

**Version:** v0.8.0

**Status:** ⬜ to do.

**Objective:** Define a complete trait surface for cryptographic operations, so application code
can depend on abstractions rather than on a specific crypto crate.

**Deliverable:** `crates/iam-pdp/src/crypto/` module, behind `--features crypto`.

**Modules and traits:**

- **`SymmetricCipher`** *(trait)* — `encrypt`, `decrypt`; covers AES-256-GCM and
  ChaCha20-Poly1305.
- **`AsymmetricEncryptor`** *(trait)* — `encrypt`, `decrypt`; covers RSA-OAEP and ECC (ECIES).
- **`Signer`** *(trait)* — `sign(&self, msg: &[u8]) -> Signature`; covers RSA-PSS, ECDSA, Ed25519.
- **`Verifier`** *(trait)* — `verify(&self, msg: &[u8], sig: &Signature) -> bool`.
- **`Hasher`** *(trait)* — `hash(&self, data: &[u8]) -> Vec<u8>`; covers SHA-2, SHA-3, BLAKE3.
- **`Mac`** *(trait)* — `compute`, `verify`; covers HMAC-SHA2.
- **`Kdf`** *(trait)* — `derive(&self, password: &[u8], salt: &[u8], params: &KdfParams) ->
  Vec<u8>`.
- **`KdfParams`** *(enum)* — `Argon2(Argon2Params)`, `Scrypt(ScryptParams)`, `Hkdf(HkdfParams)`.
- **`KemEncapsulate`** *(trait)* — post-quantum ML-KEM: `encapsulate() -> (ciphertext,
  shared_secret)`.
- **`KemDecapsulate`** *(trait)* — post-quantum ML-KEM: `decapsulate(ct) -> shared_secret`.
- **`PqSigner`** *(trait)* — post-quantum ML-DSA and SLH-DSA, NIST FIPS 204 and 205.

**Success criterion:** All traits compile with `--features crypto`. Each trait has a documented
example using hypothetical impl types. No crypto primitive ships in this crate.

---

### D10 — Alternative tokens and identity lifecycle

**Version:** v0.9.0

**Status:** ⬜ to do.

**Objective:** Extend the token trait surface to cover the modern alternatives to JWT, and add
identity lifecycle management traits — provisioning and deprovisioning via SCIM.

**Deliverable:** Extensions to `crates/iam-pdp/src/token/`, and a new
`crates/iam-pdp/src/lifecycle/` module.

**Modules and traits:**

- **`PasetoIssuer`** *(trait)* — PASETO v3 and v4, local and public.
- **`PasetoValidator`** *(trait)* — validates and extracts claims from PASETO tokens.
- **`CwtIssuer`** *(trait)* — CBOR Web Token (RFC 8392) issuance.
- **`CwtValidator`** *(trait)* — CWT validation.
- **`MacaroonMinter`** *(trait)* — creates macaroons with caveats.
- **`MacaroonVerifier`** *(trait)* — verifies a macaroon and all its caveats.
- **`ScimUserStore`** *(trait)* — SCIM 2.0 user: `create`, `get`, `update`, `delete`, `list`.
- **`ScimGroupStore`** *(trait)* — SCIM 2.0 group management.
- **`LifecycleEvent`** *(enum)* — `Provisioned`, `Deprovisioned`, `Suspended`, `Reactivated`.
- **`LifecycleSink`** *(trait)* — receives `LifecycleEvent` for downstream propagation.
- **`memory::MemoryScimUserStore`** *(struct)* — `HashMap`-backed SCIM user store, for tests.

**Success criterion:** Issue → validate round-trips pass for the PASETO and CWT memory stubs. The
SCIM user CRUD test passes against `MemoryScimUserStore`. The macaroon mint → verify →
caveat-fail test passes.

---

### D11 — Async

**Version:** v1.0.0-rc

**Status:** ⬜ to do.

**Depends on:** P3.

**Objective:** Provide async variants of every I/O-boundary trait, so users of `tokio` and
`async-std` can avoid blocking the runtime.

**Deliverable:** `Async*` trait variants in each module, gated behind `--features async`.

**Scope:**

- `AsyncAuthenticator`, `AsyncAuthorizer`, `AsyncTokenIssuer`, `AsyncTokenValidator`,
  `AsyncTokenRevoker`, `AsyncAuditSink`, `AsyncScimUserStore`, `AsyncScimGroupStore`
- Async variants of the SSO, PKI, network auth and crypto traits
- All `memory::` implementations gain `async` versions that are thin wrappers
- `IamEngine` gets an `AsyncIamEngine` variant, or feature-gated methods on the same type
- `--features async` does not affect compile time for crates that do not use it

**Success criterion:** `cargo test --features async` passes. Async and sync variants are tested
independently. No `async` code appears in the non-async feature paths.

---

### D12 — v1.0.0

**Version:** v1.0.0

**Status:** ⬜ to do.

**Objective:** Harden the API, complete the documentation, and add GNAP support. No new traits are
introduced after this phase without a minor version bump; breaking changes require v2.0.

**Scope:**

- `GnapClient` trait (RFC 9635): `request_access`, `poll_grant`, `use_access_token`
- Full Rustdoc pass: every public item, trait method and variant documented, with examples
- API stability audit: remove any `#[doc(hidden)]` items, seal traits that must not be implemented
  externally, finalize the `#[non_exhaustive]` annotations on enums
- Additional examples: `crates/iam-pdp/examples/oidc-login-flow.rs`,
  `crates/iam-pdp/examples/mtls-workload.rs`, `crates/iam-pdp/examples/scim-provisioning.rs`
- Performance baseline: `cargo bench` with criterion on the `IamEngine::authorize` hot path
- MSRV policy documented in `Cargo.toml` and the README — target: stable − 2 releases

**Success criterion:** `cargo test --all-features`, `cargo doc --all-features --no-deps` with zero
warnings, and `cargo bench` all pass on the declared MSRV. The crate is published as `v1.0.0` to
crates.io.
