# iam-rs — Roadmap

This document is the authoritative delivery plan for the `iam-rs` workspace. It has one track per
crate: **P** phases for `iam-pip`, **D** phases for `iam-pdp`. Each phase has a clear objective, a
versioned deliverable, the modules and traits it touches, and an explicit success criterion.
Phases are sequential within a track; cross-track dependencies are stated with **Depends on**.

---

## Crates

| Crate | Role | Pure |
|-------|------|------|
| `iam-pip` | PIP contracts: traits and value types | yes, zero deps beyond `thiserror`/`chrono` |
| `iam-pdp` | PDP contracts and engines | yes |
| `iam-pip-memory` | In-memory backend, one type per contract | no, and deliberately so |
| `iam-pip-conformance` | Suite every backend must pass (not published) | n/a |

A future `iam-pip-postgres` slots in beside `iam-pip-memory` and implements the same harnesses, so
it inherits the conformance suite without writing a single assertion of its own.

---

## Delivery Order

`iam-pip` comes first. Every `iam-pdp` authorization engine (D2) and the token and authentication
phases (D3, D4) consume PIP traits, so those contracts must stabilize before the PDP builds on them.
`iam-pip` is also small, which makes it the fastest crate to publish.

```
P0 ─► P1 ─────────► P2 ─────────────────────────────► P3
       │             │                                 │
D0 ─► D1 ─► D2 ─────►D3 ─► D4 ─► D5 ─► … ─► D10 ─────► D11 ─► D12
```

1. **P0** ✅ — workspace and `iam-pip` crate restored.
2. **P1** — stabilize authorization data contracts, add in-memory implementations and tests.
3. **D1, D2** — PDP core types and authorization engines on top of P1.
4. **P2** — identity and credential stores needed by D3/D4.
5. **D3 → D10** — as planned below.
6. **P3** alongside **D11** — async variants on both sides.

---

## Design Principles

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

## Out of Scope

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

**Status:** in progress — T0–T2 delivered; every decision is settled except P1-D6 (deferred).

**Objective:** Freeze the traits the D2 engines consume. After v0.1.0, any breaking change requires
a minor bump (pre-1.0 semver).

**Success criterion:** Every trait has a `memory` implementation with tests; every public item is
documented and the README example runs as a doctest; `cargo clippy --workspace --all-features
-- -D warnings` and `cargo test --workspace --all-features` are clean on the declared MSRV;
`cargo publish --dry-run -p iam-pip` succeeds.

#### Decisions

Each decision blocks the tasks listed in "Blocks". "Rec." is the proposed default.

| ID | Question | Options | Rec. | Blocks |
|----|----------|---------|------|--------|
| ✅ P1-D1 | MSRV and `no_std`. `thiserror 2.0.21` needs Rust 1.77; with `default-features = false` it uses `core::error::Error` (Rust 1.81). The declared MSRV is 1.75. | (a) `std`, MSRV 1.77<br>(b) `no_std` + `alloc`, MSRV 1.81 | **Decided:** `std`, MSRV 1.94, edition 2024 | T1 |
| ✅ P1-D2 | Shape of `PipError::NotFound`. Today `iam-pdp` maps every `NotFound` to `PrincipalNotFound`, even for a missing role or policy. | (a) keep `NotFound(String)`<br>(b) `NotFound { entity: EntityKind, id: String }` | **Decided:** (b), with `EntityKind = { Principal, Role, Policy, Resource }` — the minimum serving both this decision and P1-D8 | T2 |
| ✅ P1-D3 | Should `PipError::BackendError` carry the backend's error as `source`? | (a) `String` (keeps `Clone`/`PartialEq`)<br>(b) `Box<dyn Error + Send + Sync>` (keeps the error chain, loses `Clone`/`PartialEq`) | **Decided:** (b). `IamError::BackendError` takes the same shape so the chain is not flattened at the boundary | T2 |
| ✅ P1-D4 | `AttributeValue` variants and `Attributes` map type. | Variants: add `Float(f64)`? a timestamp variant? Map: `HashMap` or `BTreeMap` | **Decided:** `AttributeValue` is `Boolean | Date | DateTime | Float | Integer | List | Object | String | Time`; `Attributes` becomes a `BTreeMap` for deterministic iteration. Temporal values get their own variants (`chrono` `NaiveDate` / `DateTime<Utc>` / `NaiveTime`), reversing the initial "timestamps as `Integer`" recommendation, and `Object` makes the enum recursive. `Float` rules out ever deriving `Eq`/`Hash`; `Equals` against NaN never matches. Consequence: `chrono` is a **public dependency** of `iam-pip`, so its next major release is a breaking change here | T3 |
| ✅ P1-D5 | ID types (`RoleId`, `Permission`, `Relation`). | (a) `String` aliases (current, same as `iam-pdp`'s `PrincipalId`)<br>(b) newtypes<br>(c) associated types on the traits | **Decided:** (c), with the parameter in two places. The trait **decides** the type (`type RoleId: Clone + Eq + Hash + Display;`), because a given store has exactly one id type — a generic `trait PolicyStore<R, P>` would allow several impls per store, wreck inference, and propagate `R`/`P` through `RbacEngine` into `IamEngine`. The struct **carries** it (`struct Role<R>`), since a struct cannot hold an associated type at all. Bounds live on the trait's associated type and on the impls, never on the struct declaration, or they propagate to every mention of `Role<R>` and can never be removed. Applies to `RoleId`, `Permission` and `Relation`; `Policy` is untouched (its `id`/`resource`/`action` are plain `String`). `iam-pdp` engines stay `<S: PolicyStore>` and say `S::RoleId`; `dyn` still works by spelling the associated types out. Cost to the integrator: a `Uuid` id must implement `Display` and `Hash` even though nothing in the workspace uses either yet | T4 |
| P1-D6 | Trait conventions. | IDs as `&str` everywhere (today some methods take `&String`); return `Vec`; all traits dyn-compatible; blanket impls for `&T`, `Box<T>`, `Arc<T>` | **Open — deferred.** Revisit once P1-D5's associated types are in place, since they decide what dyn-compatibility costs | T4 |
| ✅ P1-D7 | RBAC role hierarchy: `Role::parent_roles` and `RoleHierarchy` are two sources of truth. | (a) keep `parent_roles`, remove `RoleHierarchy`<br>(b) remove `parent_roles`, keep `RoleHierarchy` | **Decided:** (a). The store returns direct parents; the PDP does traversal and cycle detection. The `RoleHierarchy` trait goes away | T5 |
| ✅ P1-D8 | ABAC: one ID space for subjects and resources (`"alice"` can be both). | (a) `get_attributes(id)`<br>(b) `get_attributes(kind: EntityKind, id)` | **Decided:** (b), reusing the `EntityKind` landed in T2. Environment attributes stay in the request context, not the PIP | T6 |
| ✅ P1-D9 | ReBAC write methods (`write`, `delete`): writing data is the PAP's job. | (a) keep them in `RelationshipStore`<br>(b) split into `RelationshipReader` + `RelationshipWriter`<br>(c) read-only trait; writes stay out of `iam-pip` | **Decided:** (c). `RelationshipStore` is read-only; the memory store fills itself with inherent methods | T7 |
| ✅ P1-D10 | `Rewrite` (computed relations) is schema evaluated by the PDP, not data. | (a) keep in `iam-pip`<br>(b) move to `iam-pdp::authz::rebac` | **Decided:** (b). `Rewrite` is schema, not data | T7 |
| ✅ P1-D11 | ReBAC userset subjects (`group:eng#member`). | (a) subject is an opaque string, convention documented<br>(b) `Subject` enum now | **Decided:** (a) for P1 — the convention is documented, not typed. Revisit in D2 | T7 |
| ✅ P1-D12 | PBAC: who matches `resource`/`action`? | (a) repository returns exact matches<br>(b) repository may return a superset; the PDP does final matching | **Decided:** (b). The repository may return a superset; the `*` wildcard semantics are owned by `iam-pdp`, and the returned order is the evaluation order | T8 |
| ✅ P1-D13 | Freezing structs (`Role`, `Policy`, `Relationship`) while D2 may need more fields. | (a) public fields, adding one is breaking<br>(b) `#[non_exhaustive]` + constructors | **Decided:** hybrid. Structs `#[non_exhaustive]` + `new()`/`with_*`; enums stay exhaustive so `iam-pdp` gets a compile error on new variants (a new variant is a minor bump before 1.0) | T2–T8 |
| ✅ P1-D14 | Name and scope of the in-memory backend. | (a) `memory` feature inside `iam-pip`<br>(b) a separate crate per backend | **Decided:** (b), reversing the initial recommendation. One crate per backend (`iam-pip-memory`, later `iam-pip-postgres`), so `iam-pip` keeps zero dependencies and the Purity principle survives the first SQL driver. One type per contract, filled through inherent methods. `iam-pdp`'s `memory` feature pulls `dep:iam-pip-memory` and re-exports `MemoryRelationshipStore` | T9 |

#### Tasks

| ID | Task | Done when | Depends on |
|----|------|-----------|------------|
| ✅ T0 | CI workflow (`.github/workflows/ci.yml`, on PR and push to `main`): `cargo fmt --check`, clippy `-D warnings`, `cargo nextest` + doctests, `cargo doc` with warnings denied, `cargo check` on the MSRV read from `Cargo.toml`. Also closes the remaining D0 item. All jobs pass locally. | CI is green on `main` | — |
| ✅ T1 | Apply P1-D1: `rust-version = 1.94`, edition 2024 (resolver 3), `thiserror` with `std`. | `cargo +<MSRV> check --workspace --all-features` passes | P1-D1 |
| ✅ T2 | Rework `PipError` (P1-D2, P1-D3, P1-D13); add `EntityKind`. Update `From<PipError> for IamError` in `iam-pdp` so each entity maps to its own variant (`RoleNotFound`, `PolicyNotFound`, …). Adds `IamError::ResourceNotFound`. | Unit test in `iam-pdp` covers every mapping | P1-D2, P1-D3, P1-D13 |
| ✅ T3 | Finalize `AttributeValue` / `Attributes` (P1-D4, P1-D13). Document the NaN rule for `Equals` and that ordering conditions are integer-only (see D2). Note: nothing in `iam-pdp` matches on `AttributeValue` today, so "new match arms" proves nothing on its own. | A unit test builds every variant and reads it back through `Attributes`; `cargo check --workspace --all-features` is clean | P1-D4 |
| T4 | Apply P1-D5: associated ID types on the traits, bound by `Clone + Eq + Hash + Display`; make `Role<R>` and `Relationship<Rel>` generic, with no bounds on the struct declarations. `RebacEngine`'s `Authorizer` impl is bounded to `S: RelationshipStore<Relation = Action>`, since `AccessRequest::action` is a `String` and nothing can turn it into an arbitrary `S::Relation` — a store with another relation type keeps `check()` but gets no `Authorizer`, so it cannot go into a `CompositePdp`. `RoleHierarchy` is made generic here and removed in T5. P1-D6 is deferred, so the `&str` sweep and the blanket impls are not in this task. | `iam-pip` and `iam-pdp` compile; a compile-time test pins each trait as `dyn Trait` with its associated types spelled out | P1-D5 |
| T5 | RBAC: apply P1-D7 — remove the `RoleHierarchy` trait; document that `get_permissions_for` returns direct permissions only. The `resource:action` convention is dropped: P1-D5 makes `Permission` the integrator's type, which cannot carry a string convention. | `RbacEngine` in `iam-pdp` compiles against the new trait | T4, P1-D7 |
| T6 | ABAC: apply P1-D8; document `NotFound` vs empty map. | Trait and docs merged | T2, T4, P1-D8 |
| T7 | ReBAC: apply P1-D9, P1-D10, P1-D11; move `Rewrite` to `iam-pdp` if (b). | `RebacEngine` compiles; `iam-pip` has no write methods if (c) | T4, P1-D9..D11 |
| T8 | PBAC: apply P1-D12; document ordering (returned order = evaluation order) and superset semantics. | `PbacEngine` compiles | T4, P1-D12 |
| ✅ T9 | `iam-pip-memory` crate: one `RwLock`-backed type per contract (`MemoryPolicyStore`, `MemoryAttributeProvider`, `MemoryRelationshipStore`, `MemoryPolicyRepository`), filled through inherent methods. `MemoryRelationshipStore` moved out of `iam-pdp`, whose `memory` feature now pulls `dep:iam-pip-memory` and re-exports it. **Pulled forward, ahead of T5–T8:** the stores will be rewritten as those tasks change the contracts, which is the price of having a real consumer of the API from now on. | No PIP store left in `iam-pdp/src/memory` | P1-D14 |
| ✅ T10 (part) | `iam-pip-conformance` crate: one suite per contract, each driven by a harness the backend implements, so every backend is held to the same promises. Replayed against `iam-pip-memory` in `crates/iam-pip-conformance/tests/memory.rs`. **Still open:** the `FailingStore` half — each `iam-pdp` engine must turn a store error into `Deny` or `Err`. | Conformance green for every backend; `FailingStore` tests still to write | T9 |
| T11 | Docs: `#![deny(missing_docs)]`; doc example per trait; `#![doc = include_str!("../README.md")]` so the README example is a doctest; update `docs/authz/{rbac,abac,rebac,pbac}.md` code snippets to the real `iam_pip` / `iam_pdp` paths. | `cargo test --doc` and `cargo doc` with warnings denied pass | T5–T9 |
| T12 | Release: put `version` back on the `iam-pip` workspace dependency (needed to publish `iam-pdp`); check that the `iam-pip` name is free on crates.io; add `CHANGELOG.md`; `cargo publish --dry-run -p iam-pip`; tag `iam-pip-v0.1.0`. | Dry run passes; publishing is a separate go/no-go | T0–T11 |

Critical path: decisions → T1 → T2/T3/T4 (parallel) → T5–T8 (parallel) → T9 → T10/T11 → T12.

---

### P2 — Identity and credential stores

**Version:** `iam-pip` v0.2.0

**Depends on:** P1.

**Objective:** Add the data contracts the PDP needs to authenticate principals and manage tokens,
so D3 and D4 do not define their own storage traits.

**Scope:**

| Item | Kind | Notes |
|------|------|-------|
| `PrincipalStore` | trait | Look up a principal and its attributes by ID or login name |
| `CredentialStore` | trait | Stored verifiers: password hash, OTP secret, WebAuthn public key, trusted cert fingerprint |
| `RevocationStore` | trait | Revoked token IDs (D3 `TokenRevoker`) |
| `ApiKeyStore` | trait | API key hash → principal (D3) |
| `memory` impls | structs | One per trait |

**Success criterion:** Each trait has a memory implementation and tests. D3 and D4 reference these
traits instead of declaring storage traits in `iam-pdp`.

---

### P3 — Async

**Version:** `iam-pip` v1.0.0-rc (released with D11)

**Depends on:** P2.

**Objective:** `Async*` variants of every PIP trait behind an `async` feature, so backends using
`tokio` or `async-std` do not block the runtime.

**Success criterion:** `cargo test -p iam-pip --features async` passes; no async code in
non-async feature paths.

---

## Track D — `iam-pdp`

### D0 — Scaffold

**Status:** ✅ 2026-12-03 — moved to `crates/iam-pdp`; CI tracked as P1-T0.

**Objective:** Establish the repository structure so all subsequent phases have a stable home.
No runtime logic is delivered in this phase.

**Deliverable:** Repository skeleton, no version published.

**Scope:**
- `Cargo.toml` with all feature flags declared (all off by default except `std`)
- `README.md` and `ROADMAP.md`
- `docs/` directory with placeholder files for each documentation topic
- `crates/iam-pdp/src/lib.rs` — empty, with `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`
- `crates/iam-pdp/src/` module stubs (empty `mod` declarations) for every module introduced in later phases
- `crates/iam-pdp/examples/` with at least one documented example stub
- CI pipeline: `cargo check --all-features`, `cargo clippy --all-features`, `cargo test`

**Success criterion:** `cargo check --all-features` exits 0 on a fresh clone with no additional
dependencies.

---

### D1 — Core Types

**Version:** v0.0.1

**Objective:** Define the foundational types that every other phase depends on. These types must
be stable; breaking changes after this phase require a major version bump.

**Deliverable:** Published `v0.0.1` crate with `crates/iam-pdp/src/identity/`, `crates/iam-pdp/src/assurance/`, `crates/iam-pdp/src/error/`,
and `crates/iam-pdp/src/audit/`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `Principal` | struct | Identifier (ID string + optional display name + optional tenant) |
| `Credential` | enum | `Password`, `ApiKey`, `Otp`, `WebAuthn`, `Certificate`, `BearerToken` |
| `AuthContext` | struct | `principal`, `assurance`, `claims`, `authenticated_at`, `expires_at` |
| `ClaimSet` | struct | Typed key-value bag of identity claims |
| `AssuranceLevel` | enum | `Ial1`/`Ial2`/`Ial3`, `Aal1`/`Aal2`/`Aal3`, `Fal1`/`Fal2` |
| `IamError` | enum | Exhaustive error taxonomy used by all traits |
| `AuditEvent` | enum | Variants for every security-relevant event |
| `AuditSink` | trait | `fn record(&self, event: AuditEvent)` — fire-and-forget |

**Success criterion:** `cargo test` passes; every public item has a doc-comment; a documentation
example compiles for `Principal`, `Credential`, and `AuthContext`.

---

### D2 — Authorization Engines

**Version:** v0.1.0

**Depends on:** P1 (the RBAC/ABAC/ReBAC/PBAC engines consume `iam-pip` traits).

**Objective:** Deliver the authorization layer: trait definitions and four memory-backed
implementations covering the most common policy models.

**Inherited from P1-D4:** `Condition::GreaterThan` / `LessThan` carry a `threshold: i64`, so
`AttributeValue::Float`, `Date`, `DateTime` and `Time` can never satisfy an ordering condition and
no compile error says so. All four are naturally ordered, and date ranges are a common ABAC rule
("valid between"), so the gap is wider than `Float` alone. Decide here whether the threshold widens
or ordering stays integer-only.

**Also inherited:** `iam_pdp::identity::Timestamp` is a `u64` of Unix seconds while
`RequestContext::timestamp` feeds attribute maps that now have a `DateTime` variant. Pick one
encoding for request time.

**Deliverable:** `crates/iam-pdp/src/authz/` module tree; `memory` feature enables `memory::authz::*`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `Authorizer` | trait | `fn authorize(&self, req: &AccessRequest) -> Decision` |
| `AccessRequest` | struct | `subject`, `resource`, `action`, `context: RequestContext` |
| `RequestContext` | struct | Arbitrary attribute bag for ABAC/PBAC evaluation |
| `Decision` | struct | `effect: Effect`, `reason: Option<String>` |
| `Effect` | enum | `Allow`, `Deny` |
| `PolicySet` | — | Replaced by `iam_pip::pbac::PolicyRepository` |
| `memory::RbacAuthorizer` | struct | Role-to-permission mapping, in-memory |
| `memory::AbacAuthorizer` | struct | Attribute-based rules, in-memory |
| `memory::RebacAuthorizer` | struct | Relationship graph (Zanzibar-style), in-memory |
| `memory::PbacAuthorizer` | struct | Policy-document evaluation, in-memory |
| `CompositePdp` | struct | Chains multiple `Authorizer` impls with configurable strategy |

**Success criterion:** A 3 × 4 test matrix passes: three algorithms (allow, deny, abstain) × four
engine types (RBAC, ABAC, ReBAC, PBAC). `CompositePdp` tests cover first-applicable and
unanimous-deny strategies.

---

### D3 — Token Traits

**Version:** v0.2.0

**Depends on:** P2 (revocation and API key stores).

**Objective:** Define the token lifecycle traits and ship memory-backed implementations for
testing round-trips without a real JWT or crypto library.

**Deliverable:** `crates/iam-pdp/src/token/` module; `memory` feature enables `memory::token::*`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `TokenIssuer` | trait | `fn issue(&self, ctx: &AuthContext) -> Result<IssuedToken, IamError>` |
| `TokenValidator` | trait | `fn validate(&self, raw: &str) -> Result<AuthContext, IamError>` |
| `TokenRevoker` | trait | `fn revoke(&self, token_id: &str) -> Result<(), IamError>` |
| `IssuedToken` | struct | `raw`, `token_type`, `expires_at` |
| `TokenType` | enum | `Jwt`, `Session`, `ApiKey`, `Opaque` |
| `memory::MemoryTokenIssuer` | struct | Issues random opaque tokens, stores in a HashMap |
| `memory::MemoryTokenValidator` | struct | Validates against the same in-memory store |
| `memory::MemoryApiKeyStore` | struct | Simple API key registry |

**Success criterion:** Issue → validate round-trip test passes for all three memory token types.
Revocation test confirms that a revoked token fails validation. All tests run without any crypto
dependency.

---

### D4 — Authentication Traits

**Version:** v0.3.0

**Depends on:** P2 (credential store).

**Objective:** Define the authentication boundary trait and document the contract for every
supported credential type. Memory implementations cover all variants for testing.

**Deliverable:** `crates/iam-pdp/src/authn/` module; `memory` feature enables `memory::authn::*`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `Authenticator` | trait | `fn authenticate(&self, cred: &Credential) -> Result<AuthContext, IamError>` |
| `CredentialVerifier` | trait | Per-type verifier (composable alternative to a monolithic authenticator) |
| `RiskSignal` | struct | IP, device, behavior signals for risk-based auth |
| `RiskEvaluator` | trait | `fn evaluate(&self, signals: &RiskSignal) -> RiskScore` |
| `memory::MemoryPasswordAuth` | struct | Bcrypt-free hash comparison for tests |
| `memory::MemoryTotpAuth` | struct | Deterministic TOTP for tests (fixed clock) |
| `memory::MemoryWebAuthnAuth` | struct | Stub returning a fixed `AuthContext` |
| `memory::MemoryCertAuth` | struct | Validates against a list of trusted DER bytes |

**Success criterion:** Each `memory::*` authenticator has a positive and a negative test.
`RiskEvaluator` has a threshold test. All credential variants of `Credential` are covered by at
least one test.

---

### D5 — IamEngine

**Version:** v0.4.0

**Objective:** Deliver the central integration point: `IamEngine` and its builder. This is the
primary API surface users interact with.

**Deliverable:** `crates/iam-pdp/src/engine/` module; at least one complete working example using the `memory`
feature; `crates/iam-pdp/examples/basic-web-middleware.rs`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `IamEngine` | struct | Holds boxed trait objects, enforces assurance, routes calls |
| `IamEngineBuilder` | struct | Type-safe builder; compile error if required traits are missing |
| `IamEngine::login` | method | `(credential) -> Result<IssuedToken, IamError>` |
| `IamEngine::authenticate` | method | `(token: &str) -> Result<AuthContext, IamError>` |
| `IamEngine::authorize` | method | `(&ctx, resource, action) -> Decision` |
| `IamEngine::check` | method | `(&ctx, permission: &str) -> bool` — convenience wrapper |
| Assurance enforcement | logic | Rejects `AuthContext` below `min_assurance` before authorization |
| Audit integration | logic | Emits `AuditEvent` to the registered `AuditSink` on every call |

**Success criterion:** The `crates/iam-pdp/examples/basic-web-middleware.rs` example compiles and runs with
`cargo run --example basic-web-middleware --features memory,web`. Integration tests cover: login
failure, authentication failure (expired/invalid token), authorization denial, assurance rejection.

---

### D6 — SSO Traits

**Version:** v0.5.0

**Objective:** Define the trait surface for delegated authentication flows. No protocol parsing;
traits describe the exchange contracts only.

**Deliverable:** `crates/iam-pdp/src/sso/` module, behind `--features sso`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `OAuth2Flow` | trait | Authorization-code + PKCE: `start_flow`, `exchange_code` |
| `OidcProvider` | trait | `userinfo`, `jwks_uri`, `id_token_validate` |
| `SamlIdp` | trait | `authn_request`, `validate_response` |
| `AuthZenClient` | trait | OpenID AuthZEN `access_evaluation` endpoint contract |
| `SsoSession` | struct | Common session envelope for all SSO flows |
| `memory::MemoryOAuth2Flow` | struct | Returns a fixed authorization URL and a fixed token |

**Success criterion:** Each trait has a memory stub and a round-trip test. No HTTP client
dependency appears in `crates/iam-pdp/src/sso/`.

---

### D7 — Workload Identity and PKI Traits

**Version:** v0.6.0

**Objective:** Define traits for machine/workload identity, certificate lifecycle, and PKI
protocols used in zero-trust environments.

**Deliverable:** `crates/iam-pdp/src/pki/` module, behind `--features pki`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `SpiffeValidator` | trait | Validates SPIFFE SVIDs (X.509 or JWT) |
| `MtlsPolicy` | trait | `fn allow(&self, peer_cert: &[u8], resource: &str) -> Decision` |
| `AcmeClient` | trait | Order, finalize, download certificate (RFC 8555 contract) |
| `CmpClient` | trait | CMP (RFC 4210) enrollment and renewal |
| `EstClient` | trait | EST (RFC 7030) simple enroll and re-enroll |
| `ScepClient` | trait | SCEP enrollment contract |
| `CertStore` | trait | `fn get(&self, subject: &str) -> Option<Vec<u8>>` |

**Success criterion:** Each trait compiles with `--features pki`. Memory stubs exist for
`SpiffeValidator`, `MtlsPolicy`, and `CertStore`. No X.509 parsing library is a mandatory
dependency.

---

### D8 — Network Authentication Traits

**Version:** v0.7.0

**Objective:** Define trait contracts for network-layer authentication protocols used in
enterprise and campus environments.

**Deliverable:** `crates/iam-pdp/src/netauth/` module, behind `--features network-auth`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `EapMethod` | trait | `fn process(&self, input: &[u8]) -> EapResponse` — covers TLS/TTLS/PEAP/FAST |
| `RadiusHandler` | trait | `fn handle(&self, request: &RadiusPacket) -> RadiusPacket` |
| `KerberosAuthenticator` | trait | `fn get_tgt(&self, principal: &str, password: &[u8]) -> Result<Ticket, IamError>` |
| `EapResponse` | enum | `Challenge(Vec<u8>)`, `Success(AuthContext)`, `Failure(IamError)` |
| `RadiusPacket` | struct | Code, identifier, attributes (typed) |
| `Ticket` | struct | Opaque Kerberos ticket envelope |

**Success criterion:** Each trait compiles with `--features network-auth`. Memory stubs return
deterministic responses for `EapMethod` (single-round success) and `RadiusHandler`. No external
protocol library is a mandatory dependency.

---

### D9 — Crypto Traits

**Version:** v0.8.0

**Objective:** Define a complete trait surface for cryptographic operations so application code
can depend on abstractions, not on a specific crypto crate.

**Deliverable:** `crates/iam-pdp/src/crypto/` module, behind `--features crypto`.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `SymmetricCipher` | trait | `encrypt`, `decrypt` — covers AES-256-GCM, ChaCha20-Poly1305 |
| `AsymmetricEncryptor` | trait | `encrypt`, `decrypt` — covers RSA-OAEP, ECC (ECIES) |
| `Signer` | trait | `sign(&self, msg: &[u8]) -> Signature` — covers RSA-PSS, ECDSA, Ed25519 |
| `Verifier` | trait | `verify(&self, msg: &[u8], sig: &Signature) -> bool` |
| `Hasher` | trait | `hash(&self, data: &[u8]) -> Vec<u8>` — covers SHA-2, SHA-3, BLAKE3 |
| `Mac` | trait | `compute`, `verify` — covers HMAC-SHA2 |
| `Kdf` | trait | `derive(&self, password: &[u8], salt: &[u8], params: &KdfParams) -> Vec<u8>` |
| `KdfParams` | enum | `Argon2(Argon2Params)`, `Scrypt(ScryptParams)`, `Hkdf(HkdfParams)` |
| `KemEncapsulate` | trait | Post-quantum: `encapsulate() -> (ciphertext, shared_secret)` — ML-KEM |
| `KemDecapsulate` | trait | Post-quantum: `decapsulate(ct) -> shared_secret` — ML-KEM |
| `PqSigner` | trait | Post-quantum: ML-DSA, SLH-DSA (NIST FIPS 204/205) |

**Success criterion:** All traits compile with `--features crypto`. Each trait has a documented
example using hypothetical impl types. No crypto primitive ships in this crate.

---

### D10 — Alternative Tokens and Identity Lifecycle

**Version:** v0.9.0

**Objective:** Extend the token trait surface to cover modern alternatives to JWT, and add
identity lifecycle management traits (provisioning, deprovisioning via SCIM).

**Deliverable:** Extensions to `crates/iam-pdp/src/token/` and new `crates/iam-pdp/src/lifecycle/` module.

**Modules and traits:**

| Item | Kind | Notes |
|------|------|-------|
| `PasetoIssuer` | trait | PASETO v3 (local + public) and v4 (local + public) |
| `PasetoValidator` | trait | Validates and extracts claims from PASETO tokens |
| `CwtIssuer` | trait | CBOR Web Token (RFC 8392) issuance |
| `CwtValidator` | trait | CWT validation |
| `MacaroonMinter` | trait | Creates macaroons with caveats |
| `MacaroonVerifier` | trait | Verifies macaroon and all caveats |
| `ScimUserStore` | trait | SCIM 2.0 user: `create`, `get`, `update`, `delete`, `list` |
| `ScimGroupStore` | trait | SCIM 2.0 group management |
| `LifecycleEvent` | enum | `Provisioned`, `Deprovisioned`, `Suspended`, `Reactivated` |
| `LifecycleSink` | trait | Receives `LifecycleEvent` for downstream propagation |
| `memory::MemoryScimUserStore` | struct | HashMap-backed SCIM user store for tests |

**Success criterion:** Issue → validate round-trips for PASETO and CWT memory stubs pass.
SCIM user CRUD test passes against `MemoryScimUserStore`. Macaroon mint → verify → caveat-fail
test passes.

---

### D11 — Async

**Version:** v1.0.0-rc

**Depends on:** P3.

**Objective:** Provide async variants of every I/O-boundary trait so users of `tokio` and
`async-std` can avoid blocking the runtime.

**Deliverable:** `Async*` trait variants in each module, gated behind `--features async`.

**Scope:**
- `AsyncAuthenticator`, `AsyncAuthorizer`, `AsyncTokenIssuer`, `AsyncTokenValidator`,
  `AsyncTokenRevoker`, `AsyncAuditSink`, `AsyncScimUserStore`, `AsyncScimGroupStore`
- Async variants of SSO, PKI, network auth, and crypto traits
- All `memory::` implementations gain `async` versions that are thin wrappers
- `IamEngine` gets an `AsyncIamEngine` variant (or feature-gated methods on the same type)
- `--features async` does not affect compile time for crates that do not use it

**Success criterion:** `cargo test --features async` passes. Async and sync variants are tested
independently. No `async` code appears in the non-async feature paths.

---

### D12 — v1.0.0

**Version:** v1.0.0

**Objective:** Harden the API, complete documentation, and add GNAP support. No new traits are
introduced after this phase without a minor version bump; breaking changes require v2.0.

**Scope:**
- `GnapClient` trait (RFC 9635): `request_access`, `poll_grant`, `use_access_token`
- Full Rustdoc pass: every public item, every trait method, every variant documented with examples
- API stability audit: remove any `#[doc(hidden)]` items, seal traits that must not be implemented
  externally, finalize `#[non_exhaustive]` annotations on enums
- Additional examples: `crates/iam-pdp/examples/oidc-login-flow.rs`, `crates/iam-pdp/examples/mtls-workload.rs`,
  `crates/iam-pdp/examples/scim-provisioning.rs`
- Performance baseline: `cargo bench` with criterion for `IamEngine::authorize` hot path
- MSRV policy documented in `Cargo.toml` and README (target: stable − 2 releases)

**Success criterion:** `cargo test --all-features`, `cargo doc --all-features --no-deps` (zero
warnings), and `cargo bench` all pass on the declared MSRV. The crate is published as `v1.0.0`
to crates.io.

---

## Version Summary

| Phase | Crate   | Version     | Theme                        |
|-------|---------|-------------|------------------------------|
| P0    | iam-pip | (unreleased)| Workspace & crate restore    |
| P1    | iam-pip | v0.1.0      | Authorization data contracts |
| P2    | iam-pip | v0.2.0      | Identity & credential stores |
| P3    | iam-pip | v1.0.0-rc   | Async                        |
| D0    | iam-pdp | (unreleased)| Scaffold                     |
| D1    | iam-pdp | v0.0.1      | Core Types                   |
| D2    | iam-pdp | v0.1.0      | Authorization Engines        |
| D3    | iam-pdp | v0.2.0      | Token Traits                 |
| D4    | iam-pdp | v0.3.0      | Authentication Traits        |
| D5    | iam-pdp | v0.4.0      | IamEngine                    |
| D6    | iam-pdp | v0.5.0      | SSO Traits                   |
| D7    | iam-pdp | v0.6.0      | Workload Identity & PKI      |
| D8    | iam-pdp | v0.7.0      | Network Authentication       |
| D9    | iam-pdp | v0.8.0      | Crypto Traits                |
| D10   | iam-pdp | v0.9.0      | Alternative Tokens & SCIM    |
| D11   | iam-pdp | v1.0.0-rc   | Async                        |
| D12   | iam-pdp | v1.0.0      | Stability & GNAP             |
