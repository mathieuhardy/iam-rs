# iam-rs architecture

## What is it?

`iam-rs` is a Cargo workspace of complementary crates, each mapping to one component of the standard
IAM architecture:

**`iam-pip`** (`crates/iam-pip`) — the Policy Information Point. It defines the **data retrieval
traits** (`PolicyStore`, `SsdStore`, `RelationshipStore`, `AttributeProvider`, `PolicyRepository`), the shared
value types (`AttributeValue`, `Attributes`, `EntityKind`) and `PipError`. Integrators implement
these traits.

**`iam-pip-memory`** (`crates/iam-pip-memory`) — an in-memory implementation of every `iam-pip`
trait (`MemoryPolicyStore`, `MemorySsdStore`, `MemoryAttributeProvider`, `MemoryRelationshipStore`,
`MemoryPolicyRepository`), for tests and examples.

**`iam-pip-conformance`** (`crates/iam-pip-conformance`) — one test suite per `iam-pip` trait, which
any backend replays to prove it honours the contract.

**`iam-pdp`** (`crates/iam-pdp`) — the Policy Decision Point. It orchestrates authentication,
authorization (RBAC/ABAC/ReBAC/PBAC), tokens and audit. It depends on `iam-pip` to get its data,
without knowing how that data is stored.

The core philosophy is **functional purity**: no crate in the workspace performs I/O directly.

### Workspace layout

```
iam-rs/
├── Cargo.toml          # virtual workspace: members, shared package metadata and dependency versions
├── ROADMAP.md          # delivery plan for every crate
├── docs/               # conceptual documentation shared by all crates
└── crates/
    ├── iam-pip/              # PIP contracts (no dependency on other workspace crates)
    │   └── src/{attributes,entity,error,rbac,abac,rebac,pbac}.rs
    ├── iam-pip-memory/       # in-memory PIP backend (depends on iam-pip)
    ├── iam-pip-conformance/  # PIP contract test suites (depends on iam-pip)
    └── iam-pdp/              # PDP engine (depends on iam-pip)
        ├── src/
        └── examples/
```

### Dependency rule

Dependencies only point "down" the information flow: `iam-pdp → iam-pip`. `iam-pip` never depends on
`iam-pdp`. Any type that both crates need (attribute values, errors returned by data sources) lives
in `iam-pip`; `iam-pdp` re-exports it where convenient (e.g. `iam_pdp::identity::Attributes`) and
converts `PipError` into `IamError` via `From`.

Shared versions (`thiserror`, `async-trait`, `iam-pip` itself) and package metadata (edition,
license, MSRV) are declared once in the root `Cargo.toml` under `[workspace.dependencies]` /
`[workspace.package]`.

## How it works

### The IAM ecosystem: PEP, PDP, PAP, PIP

The standard IAM architecture (from XACML/OASIS) distinguishes four functional components:

```
┌─────────────────────────────────────────────────────────────────┐
│                      APPLICATION / MIDDLEWARE                   │
│                                                                 │
│   ┌───────────┐    request     ┌───────────┐                    │
│   │  Client   │ ─────────────► │    PEP    │                    │
│   │ (Browser/ │                │  Policy   │                    │
│   │   API)    │ ◄───────────── │Enforcement│                    │
│   └───────────┘    response    │   Point   │                    │
│                                └─────┬─────┘                    │
│                                      │ authz request            │
│                                      ▼                          │
│   ┌───────────┐  attributes   ┌───────────┐  policies  ┌─────┐  │
│   │    PIP    │ ─────────────►│    PDP    │◄───────────│ PAP │  │
│   │  Policy   │               │  Policy   │            │ Pol │  │
│   │Information│               │ Decision  │            │Admin│  │
│   │   Point   │               │   Point   │            │Point│  │
│   └───────────┘               └───────────┘            └─────┘  │
│   iam-pip traits               iam-pdp                          │
│   (implemented by              (evaluates decisions)            │
│    the integrator)                                              │
└─────────────────────────────────────────────────────────────────┘
```

- **PEP (Policy Enforcement Point)**: the web middleware (Axum, Actix-web). It intercepts requests,
  calls the PDP, and enforces the decision (allow/deny).
- **PDP (Policy Decision Point)**: the role of `iam-pdp`. It evaluates policies and returns a
  decision.
- **PAP (Policy Administration Point)**: the policy administration interface. `iam-pdp` provides the
  types; the admin UI/API is up to the integrator.
- **PIP (Policy Information Point)**: external data source (attributes, roles, policies,
  relationships). The contracts (traits) are defined in **`iam-pip`**; the integrator provides the
  concrete implementations (PostgreSQL, LDAP, Redis, HTTP…).

### iam-pdp as the PDP, iam-pip as the PIP contracts

`iam-pdp` positions itself exclusively as a PDP. It performs no I/O directly: all data sources
(users, roles, policies, tokens) are injected through Rust traits defined in `iam-pip`. This
enables:

- Unit tests without a database
- Integration with any backend (PostgreSQL, Redis, MongoDB, LDAP, etc.)
- Composition of several attribute sources

### The multi-engine pattern

There is a single engine type, `IamEngine`, and an application builds as many instances as it has
security postures. Each instance gets its own authenticators, authorizer, token issuer and
validator, audit logger and assurance requirement:

```
login_engine  — Authenticator + TokenIssuer            (interactive login: password, OTP)
data_engine   — TokenValidator + RBAC Authorizer       (data API)
admin_engine  — TokenValidator + ABAC Authorizer       (admin API, can require AAL2)
```

For example, `admin_engine` can require AAL2 (MFA) with `require_assurance`, while `data_engine`
accepts any valid token.

## Full pipeline: request → Decision → response

```
HTTP Request
     │
     ▼
┌─────────────────────────────────────────────────────┐
│  PEP (Axum/Actix middleware)                        │
│                                                     │
│  1. Extract the credential from the request         │
│     (Bearer token, Cookie, API key, mTLS cert)      │
│                                                     │
│  2. Call IamEngine::authenticate(raw_token)         │
│     (or IamEngine::login(credential) on /login)     │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────┐
│  IamEngine::authenticate()                          │
│                                                     │
│  raw token → TokenValidator → AuthContext           │
│  ┌─────────────────────────────────────────────┐    │
│  │ AuthContext {                               │    │
│  │   principal: Principal,                     │    │
│  │   claims: ClaimSet,                         │    │
│  │   authenticated_at: Timestamp,              │    │
│  │   expires_at: Option<Timestamp>,            │    │
│  │   session_id: Option<String>,               │    │
│  │   assurance: Option<AssuranceLevel>,        │    │
│  │ }                                           │    │
│  └─────────────────────────────────────────────┘    │
│  Rejects the context if it is below the engine's    │
│  AssuranceRequirement (InsufficientAssurance)       │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────┐
│  IamEngine::authorize(ctx, resource, action)        │
│                                                     │
│  Builds an AccessRequest and hands it to the        │
│  Authorizer (RBAC/ABAC/ReBAC/PBAC), which fetches   │
│  its data from iam-pip implementations              │
│                                                     │
│  → Decision { effect: Effect::Allow, reason }       │
│  → Decision { effect: Effect::Deny,  reason }       │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────┐
│  PEP enforces the decision                          │
│                                                     │
│  Allow → forwards the request to the handler        │
│  Deny  → 403 Forbidden                              │
│  Err(InsufficientAssurance) from authenticate       │
│        → 401 with WWW-Authenticate: step-up         │
└─────────────────────────────────────────────────────┘
```

## What is it for?

`iam-pdp` is a foundation for:

- REST APIs protected by JWT or API keys
- Web applications with session-based authentication
- Microservice architectures with mTLS/SPIFFE
- Federated systems (OIDC Provider, SAML SP)
- Portals with adaptive MFA (risk-based auth)

## Key terms

- **Engine**: an `IamEngine` instance, which orchestrates one authentication/authorization domain.
- **Credential**: proof of identity presented (password, token, certificate, API key).
- **AuthContext**: resulting authentication context, passed on to authorization.
- **Decision**: result of policy evaluation: an `Effect` (`Allow`/`Deny`) and an optional reason.
- **AssuranceRequirement**: minimum IAL/AAL/FAL an engine requires of every authenticated context.

## In iam-pdp

```rust
use iam_pdp::authz::Effect;
use iam_pdp::prelude::*;
use std::sync::Arc;

// Build the engine (once at startup)
let engine: Arc<IamEngine> = Arc::new(
    IamEngine::builder()
        .token_validator(jwt_validator)   // your TokenValidator
        .authorizer(rbac_authorizer)      // your Authorizer, backed by iam-pip stores
        .audit(audit_logger)              // your AuditLogger
        .build(),
);

// In the handler / middleware
fn handle_request(
    engine: &IamEngine,
    raw_token: &str,
    resource: &str,
    action: &str,
) -> Result<Response, IamError> {
    // 1. Authentication
    let ctx: AuthContext = engine.authenticate(raw_token)?;

    // 2. Authorization
    let decision = engine.authorize(&ctx, resource, action);
    match decision.effect {
        Effect::Allow => Ok(proceed()),
        Effect::Deny => Err(IamError::Unauthorized {
            resource: resource.into(),
            action: action.into(),
        }),
    }
}
```

## Purity principle (no I/O in the core)

No workspace crate depends on a specific async runtime or opens a network connection. Every external
dependency is abstracted behind a trait, and data-source traits live in `iam-pip`:

```rust
// PIP trait, defined in iam-pip
pub trait AttributeProvider: Send + Sync {
    type EntityId;

    fn get_attributes(&self, entity_id: &Self::EntityId) -> Result<Attributes, PipError>;
}

// The integrator injects its concrete implementation
struct PostgresAttributeProvider { pool: PgPool }

impl AttributeProvider for PostgresAttributeProvider {
    type EntityId = Uuid;

    fn get_attributes(&self, entity_id: &Uuid) -> Result<Attributes, PipError> {
        // SQL query here
    }
}
```

## References

- [XACML 3.0 Architecture](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html)
- [NIST SP 800-162 — Guide to ABAC](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [NIST SP 800-207 — Zero Trust
  Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [BeyondCorp: A New Approach to Enterprise Security](https://research.google/pubs/pub43231/)
