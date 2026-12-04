[![Crates.io](https://img.shields.io/crates/v/iam-pdp?style=flat-square)](https://crates.io/crates/iam-pdp)
[![docs.rs](https://img.shields.io/docsrs/iam-pdp?style=flat-square)](https://docs.rs/iam-pdp)
[![CI](https://img.shields.io/github/actions/workflow/status/qwant/iam-rs/ci.yml?style=flat-square)](https://github.com/qwant/iam-rs/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](../../LICENSE)

# iam-pdp — A trait-based IAM framework for web middleware integration

**iam-pdp** provides the building blocks for Identity and Access Management in Rust web
applications. It defines the contracts (traits) for every IAM concern — authentication,
authorization, token issuance, SSO, PKI, network auth, and cryptography — and lets you inject your
own implementations.

## Two-crate design

`iam-pdp` is part of the [`iam-rs`](../../README.md) workspace.

- [**`iam-pip`**](../iam-pip) defines the **Policy Information Point** traits and the fundamental
  shared types. Implement these to plug in your own storage backend.
- **`iam-pdp`** *(this crate)* is the **Policy Decision Point** engine: authentication,
  authorization (RBAC/ABAC/ReBAC/PBAC), token issuance and validation, SSO, PKI and audit. It
  depends on the `iam-pip` traits and never performs I/O itself.

## Philosophy

- **Trait-only core, no I/O.** The library ships zero database drivers, HTTP clients, or file I/O.
  Every boundary is a Rust trait. The core compiles to a pure, allocation-minimal crate.
- **Bring your own implementations.** Implement the `iam-pip` traits against your database or HTTP
  service; plug them into `IamEngine`. The crate never forces a JWT library, ORM, or crypto backend.
- **Multiple engines per application.** Different routes can run under different `IamEngine`
  instances with different authenticators, authorizers, assurance levels, and audit hooks. A login
  endpoint and a data API endpoint have fundamentally different security postures — model that
  explicitly rather than fighting a single global config.

## Architecture Overview

```
                        Your Web Application
                               |
              ┌────────────────┴────────────────┐
              │                                 │
       /login endpoint                   /data endpoint
              │                                 │
     ┌────────▼────────┐             ┌──────────▼──────────┐
     │  login_engine   │             │    data_engine      │
     │  (IamEngine)    │             │    (IamEngine)      │
     └────────┬────────┘             └──────────┬──────────┘
              │                                 │
     ┌────────▼────────────────────────────────▼──────────┐
     │                      IamEngine                      │
     │                                                     │
     │   ┌──────────────┐      ┌──────────────────────┐   │
     │   │ Authenticator│      │ Authorizer           │   │
     │   │    trait     │      │    trait             │   │
     │   └──────────────┘      └──────────────────────┘   │
     │                                                     │
     │   ┌──────────────┐      ┌──────────────────────┐   │
     │   │ TokenIssuer  │      │ TokenValidator       │   │
     │   │    trait     │      │    trait             │   │
     │   └──────────────┘      └──────────────────────┘   │
     └─────────────────────────────────────────────────────┘
              │                                 │
     ┌────────▼────────┐             ┌──────────▼──────────┐
     │   Your impls    │             │   Your impls        │
     │  (PasswordAuth, │             │  (JwtValidator,     │
     │   TotpAuth …)   │             │   RbacAuthorizer …) │
     └─────────────────┘             └─────────────────────┘
```

The `IamEngine` acts as the Policy Enforcement Point (PEP) coordinator: it sequences calls to your
trait implementations and enforces assurance-level requirements. It never performs I/O itself.

## Feature Flags

No feature is enabled by default. Each concern sits behind its own flag; the complete list is in
`Cargo.toml` and the crate-level documentation.

| Group          | Features                                                                          |
|----------------|-----------------------------------------------------------------------------------|
| Authentication | `auth-webauthn`, `auth-otp`, `auth-certificate`, `auth-risk`                      |
| Authorization  | `authz-rbac`, `authz-abac`, `authz-rebac`, `authz-pbac`                           |
| Tokens         | `token-jwt`, `token-session`, `token-apikey`, `token-paseto`, `token-cwt`,        |
|                | `token-macaroon`                                                                  |
| SSO            | `sso-oauth2`, `sso-oidc`, `sso-saml`, `sso-authzen`, `sso-gnap`                   |
| Workload       | `workload-spiffe`, `workload-mtls`                                                |
| PKI            | `pki`, `pki-acme`, `pki-cmp`, `pki-est`, `pki-scep`                               |
| Network        | `network-dot1x`, `network-radius`, `network-kerberos`                             |
| Crypto         | `crypto`, `crypto-postquantum`                                                    |
| Cross-cutting  | `assurance`, `lifecycle`, `lifecycle-scim`, `audit`, `risk`                       |
| Runtime        | `async` — async variants of the boundary traits                                   |
| Testing        | `memory` — in-memory implementations. Tests and examples only, never production. |
| Bundles        | `web`, `enterprise`, `full`                                                       |

`web` enables the usual set for a web application: `auth-webauthn`, `auth-otp`, `authz-rbac`,
`authz-abac`, `token-jwt`, `token-session`, `token-apikey`, `sso-oidc`, `assurance` and `audit`.
`enterprise` adds SAML, SPIFFE, mTLS, SCIM and Kerberos; `full` enables everything.

## Quick Start

Add to your `Cargo.toml`:

```toml
[dependencies]
iam-pdp = { version = "0.0.1", features = ["web", "memory"] }
```

The `memory` feature provides ready-made in-memory implementations so you can get running
immediately. Replace them with your real implementations before going to production.

```rust
use iam_pdp::memory::{MemoryAuthenticator, MemoryJwtIssuer, MemoryRbacEngine};
use iam_pdp::prelude::*;

fn main() -> Result<(), IamError> {
    // ── Build the login engine ────────────────────────────────────────────────
    // This engine accepts credentials and issues tokens.
    let authenticator = MemoryAuthenticator::new();
    authenticator.add_user("alice", "hunter2")?;

    let login_engine = IamEngine::builder()
        .authenticator(authenticator)
        .token_issuer(MemoryJwtIssuer::new("demo-secret", 900))
        .build();

    // ── Build the data engine ─────────────────────────────────────────────────
    // This engine validates tokens and enforces RBAC on data resources.
    let rbac = MemoryRbacEngine::new();
    rbac.assign_role("alice", "reader")?;
    rbac.add_permission("reader", "documents/report.pdf:read")?;

    let data_engine = IamEngine::builder()
        .token_validator(MemoryJwtIssuer::new("demo-secret", 900))
        .authorizer(rbac)
        .build();

    // ── Login ─────────────────────────────────────────────────────────────────
    let token = login_engine.login(Credential::Password {
        username: "alice".into(),
        password: "hunter2".into(),
    })?;

    println!("Issued token: {}", token.raw);

    // ── Authenticate (validate the token) ────────────────────────────────────
    let ctx: AuthContext = data_engine.authenticate(&token.raw)?;

    println!("Principal: {:?}", ctx.principal);

    // ── Authorize ─────────────────────────────────────────────────────────────
    let decision = data_engine.authorize(&ctx, "documents/report.pdf", "read");

    println!("Decision: {:?}", decision.effect);

    Ok(())
}
```

A complete version, with three engines and audit logging, is in
[`examples/basic-web-middleware.rs`](examples/basic-web-middleware.rs).

## Multi-Engine Pattern

Different parts of your application carry different security requirements. Model this explicitly by
running multiple `IamEngine` instances side by side.

```rust
use iam_pdp::assurance::{Aal, AssuranceRequirement, Ial};
use iam_pdp::memory::{MemoryAbacEngine, MemoryAuthenticator, MemoryJwtIssuer, MemoryRbacEngine};
use iam_pdp::prelude::*;

// AAL1: any authenticated session.
let aal1 = AssuranceRequirement { min_ial: Ial::Ial1, min_aal: Aal::Aal1, min_fal: None };
// AAL2: requires MFA.
let aal2 = AssuranceRequirement { min_ial: Ial::Ial1, min_aal: Aal::Aal2, min_fal: None };

// ── Login engine ──────────────────────────────────────────────────────────────
// Accepts single-factor passwords. Issues short-lived session tokens.
let login_engine = IamEngine::builder()
    .authenticator(MemoryAuthenticator::new())
    .token_issuer(MemoryJwtIssuer::new("demo-secret", 900))
    .build();

// ── Data engine ───────────────────────────────────────────────────────────────
// Enforces RBAC on tenant data resources.
let data_engine = IamEngine::builder()
    .token_validator(MemoryJwtIssuer::new("demo-secret", 900))
    .authorizer(MemoryRbacEngine::new())
    .require_assurance(aal1)
    .build();

// ── Admin engine ──────────────────────────────────────────────────────────────
// Enforces ABAC on administrative resources.
// Requests authenticated below AAL2 are rejected before reaching the authorizer.
let admin_engine = IamEngine::builder()
    .token_validator(MemoryJwtIssuer::new("demo-secret", 900))
    .authorizer(MemoryAbacEngine)
    .require_assurance(aal2)
    .build();
```

`require_assurance` (feature `assurance`) is checked in `authenticate`, against the
`AuthContext::assurance` set by your `TokenValidator`. A context without an assurance level is
rejected. The `memory` validators never set one, so they cannot pass an engine that requires one.

Each engine is an independent value — store it in `Arc`, pass it to middleware, or mount
it on a specific router scope. There is no global state.

## Concepts Covered

| Category           | Standards and Concepts                                               |
|--------------------|----------------------------------------------------------------------|
| Identity           | Principal, Subject, IAL (Identity Assurance Level)                  |
| Authentication     | Password, HOTP/TOTP (RFC 4226/6238), WebAuthn/FIDO2, Certificate    |
| Assurance          | NIST SP 800-63 IAL / AAL / FAL                                       |
| Authorization      | RBAC (NIST), ABAC (XACML), ReBAC (Zanzibar), PBAC                   |
| Tokens             | JWT (RFC 7519), JWS (RFC 7515), JWE (RFC 7516), API keys, Sessions  |
| SSO                | OAuth 2.0 + PKCE (RFC 6749/7636), OIDC (OpenID Connect), SAML 2.0  |
| Workload Identity  | SPIFFE/SPIRE, mTLS policy, ACME (RFC 8555), CMP, EST, SCEP          |
| Network Auth       | 802.1X/EAP (TLS/TTLS/PEAP/FAST), RADIUS (RFC 2865), Kerberos        |
| Crypto             | AES-GCM, ChaCha20-Poly1305, RSA, ECC, Ed25519, Argon2, HKDF,        |
|                    | post-quantum (ML-KEM, ML-DSA, SLH-DSA — NIST FIPS 203/204/205)      |
| Alternative Tokens | PASETO v3/v4, CWT (RFC 8392), Macaroons                              |
| Lifecycle          | SCIM 2.0, provisioning, deprovisioning                               |
| Modern AuthZ       | OpenID AuthZEN, GNAP (RFC 9635)                                      |

## What This Crate Does NOT Do

- **No JWT parsing.** Bring your own JWT library (`jsonwebtoken`, `jwt-simple`, etc.) and wrap it
  behind `TokenValidator`.
- **No LDAP queries.** Implement `Authenticator` and call your LDAP client inside it.
- **No persistent storage.** Implement the `iam-pip` repository traits and plug in your database.
- **No HTTP request parsing.** The crate does not depend on any HTTP framework. You extract
  credentials and tokens from requests yourself and hand them to the engine.
- **No Policy Enforcement Point.** `IamEngine` coordinates logic but does not intercept HTTP
  connections. You write the middleware; the engine answers your questions.
- **No key management.** Traits for signing and verification exist; key storage and rotation are
  your concern.
- **No cryptographic primitives.** The `crypto` feature defines traits backed by whatever crypto
  library you inject. The crate ships no cipher implementations.

## Documentation

Extended documentation lives in the workspace [`docs/`](../../docs/) directory:

- [`docs/architecture.md`](../../docs/architecture.md) — Workspace layout, PEP/PDP/PAP/PIP roles,
  request pipeline
- [`docs/assurance/nist-sp800-63.md`](../../docs/assurance/nist-sp800-63.md) — How IAL / AAL / FAL
  maps to `AssuranceLevel`
- [`docs/authz/`](../../docs/authz/) — RBAC, ABAC, ReBAC, PBAC and combining algorithms
- [`docs/middleware-integration.md`](../../docs/middleware-integration.md) — Wiring an engine into
  web middleware
- One page per protocol under `docs/auth/`, `docs/tokens/`, `docs/sso/`, `docs/pki/`,
  `docs/network/`, `docs/crypto/`, `docs/workload/`

API documentation is generated with `cargo doc --all-features` and published to
[docs.rs/iam-pdp](https://docs.rs/iam-pdp).

## Roadmap

See [ROADMAP.md](../../ROADMAP.md) for the phased delivery plan, per-phase success criteria, and the
long-term scope boundary.

## Contributing

Contributions are welcome. Please open an issue before submitting a large PR so the approach can be
discussed first. All public items must be documented; `cargo doc --all-features` must produce no
warnings. Tests must pass with `cargo test --all-features`.

## License

MIT — see [LICENSE](../../LICENSE).
