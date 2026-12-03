# iam-rs architecture

## What is it?

`iam-rs` is a Cargo workspace of complementary crates, each mapping to one component of the standard IAM architecture:

| Crate | Path | Role |
|-------|------|------|
| **`iam-pip`** | `crates/iam-pip` | Policy Information Point — defines the **data retrieval traits** (`PolicyStore`, `RoleHierarchy`, `RelationshipStore`, `AttributeProvider`, `PolicyRepository`), the shared value types (`AttributeValue`, `Attributes`) and `PipError`. Integrators implement these traits. |
| **`iam-pdp`** | `crates/iam-pdp` | Policy Decision Point — orchestrates authentication, authorization (RBAC/ABAC/ReBAC/PBAC), tokens and audit. Depends on `iam-pip` to get its data, without knowing how it is stored. |

The core philosophy is **functional purity**: no crate in the workspace performs I/O directly.

### Workspace layout

```
iam-rs/
├── Cargo.toml          # virtual workspace: members, shared package metadata and dependency versions
├── ROADMAP.md          # delivery plan for every crate
├── docs/               # conceptual documentation shared by all crates
└── crates/
    ├── iam-pip/        # PIP contracts (no dependency on other workspace crates)
    │   └── src/{error,types,rbac,abac,rebac,pbac}.rs
    └── iam-pdp/        # PDP engine (depends on iam-pip)
        ├── src/
        └── examples/
```

### Dependency rule

Dependencies only point "down" the information flow: `iam-pdp → iam-pip`. `iam-pip` never depends on `iam-pdp`. Any type that both crates need (attribute values, errors returned by data sources) lives in `iam-pip`; `iam-pdp` re-exports it where convenient (e.g. `iam_pdp::identity::Attributes`) and converts `PipError` into `IamError` via `From`.

Shared versions (`thiserror`, `async-trait`, `iam-pip` itself) and package metadata (edition, license, MSRV) are declared once in the root `Cargo.toml` under `[workspace.dependencies]` / `[workspace.package]`.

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

- **PEP (Policy Enforcement Point)**: the web middleware (Axum, Actix-web). It intercepts requests, calls the PDP, and enforces the decision (allow/deny).
- **PDP (Policy Decision Point)**: the role of `iam-pdp`. It evaluates policies and returns a decision.
- **PAP (Policy Administration Point)**: the policy administration interface. `iam-pdp` provides the types; the admin UI/API is up to the integrator.
- **PIP (Policy Information Point)**: external data source (attributes, roles, policies, relationships). The contracts (traits) are defined in **`iam-pip`**; the integrator provides the concrete implementations (PostgreSQL, LDAP, Redis, HTTP…).

### iam-pdp as the PDP, iam-pip as the PIP contracts

`iam-pdp` positions itself exclusively as a PDP. It performs no I/O directly: all data sources (users, roles, policies, tokens) are injected through Rust traits defined in `iam-pip`. This enables:

- Unit tests without a database
- Integration with any backend (PostgreSQL, Redis, MongoDB, LDAP, etc.)
- Composition of several attribute sources

### The multi-engine pattern

`iam-pdp` exposes several specialized **engines** depending on the authentication domain:

```
IamEngine
├── LoginEngine      — interactive authentication (password, TOTP, FIDO2)
├── DataEngine       — machine authentication (API keys, JWT, certificates)
├── AdminEngine      — administrative operations (SCIM, key rotation)
└── FederationEngine — inbound SSO (OIDC RP, SAML SP)
```

Each engine is configured separately and can have its own assurance policies. For example, `LoginEngine` can require AAL2 (MFA), while `DataEngine` accepts API keys for internal services.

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
│  2. Call IamEngine::authenticate(credential)        │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────┐
│  IamEngine::authenticate()                          │
│                                                     │
│  Credential → AuthContext                           │
│  ┌─────────────────────────────────────────────┐    │
│  │ AuthContext {                               │    │
│  │   subject: SubjectId,                       │    │
│  │   assurance: AssuranceLevel,                │    │
│  │   attributes: AttributeSet,                 │    │
│  │   session: Option<SessionId>,               │    │
│  │   granted_scopes: ScopeSet,                 │    │
│  │ }                                           │    │
│  └─────────────────────────────────────────────┘    │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────┐
│  IamEngine::authorize(ctx, action, resource)        │
│                                                     │
│  Evaluates policies (RBAC/ABAC/ReBAC/PBAC)          │
│  against the resource's AssuranceRequirement,       │
│  fetching data from iam-pip implementations         │
│                                                     │
│  → Decision::Allow { obligations: Vec<Obligation> } │
│  → Decision::Deny  { reason: DenyReason }           │
│  → Decision::StepUp { required_aal: AalLevel }      │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────┐
│  PEP enforces the decision                          │
│                                                     │
│  Allow  → forwards the request to the handler       │
│  Deny   → 403 Forbidden                             │
│  StepUp → 401 with WWW-Authenticate: step-up        │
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

- **Engine**: high-level component that orchestrates an authentication/authorization domain.
- **Credential**: proof of identity presented (password, token, certificate, API key).
- **AuthContext**: resulting authentication context, passed on to authorization.
- **Decision**: result of policy evaluation (Allow/Deny/StepUp).
- **Obligation**: action the PEP must perform following an Allow decision (e.g. log the access).
- **AssuranceRequirement**: minimum assurance level required to access a resource.

## In iam-pdp

```rust
use iam_pdp::{IamEngine, IamConfig, Credential, AuthContext, Decision};
use iam_pdp::authz::{Action, Resource};
use std::sync::Arc;

// Build the engine (once at startup)
let engine: Arc<IamEngine> = IamEngine::builder()
    .with_user_store(Arc::new(pg_user_store))
    .with_policy_store(Arc::new(pg_policy_store))
    .with_token_issuer(Arc::new(jwt_issuer))
    .build()?;

// In the handler / middleware
async fn handle_request(
    engine: Arc<IamEngine>,
    credential: Credential,
    action: Action,
    resource: Resource,
) -> Result<Response, IamError> {
    // 1. Authentication
    let ctx: AuthContext = engine.authenticate(credential).await?;

    // 2. Authorization
    match engine.authorize(&ctx, &action, &resource).await? {
        Decision::Allow { obligations } => {
            fulfill_obligations(obligations).await?;
            Ok(proceed())
        }
        Decision::Deny { reason } => Err(IamError::Forbidden(reason)),
        Decision::StepUp { required_aal } => Err(IamError::StepUpRequired(required_aal)),
    }
}
```

## Purity principle (no I/O in the core)

No workspace crate depends on a specific async runtime or opens a network connection. Every external dependency is abstracted behind a trait, and data-source traits live in `iam-pip`:

```rust
// PIP trait, defined in iam-pip
pub trait AttributeProvider: Send + Sync {
    fn get_attributes(&self, entity_id: &str) -> Result<Attributes, PipError>;
}

// The integrator injects its concrete implementation
struct PostgresAttributeProvider { pool: PgPool }

impl AttributeProvider for PostgresAttributeProvider {
    fn get_attributes(&self, entity_id: &str) -> Result<Attributes, PipError> {
        // SQL query here
    }
}
```

## References

- [XACML 3.0 Architecture](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html)
- [NIST SP 800-162 — Guide to ABAC](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [NIST SP 800-207 — Zero Trust Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [BeyondCorp: A New Approach to Enterprise Security](https://research.google/pubs/pub43231/)
