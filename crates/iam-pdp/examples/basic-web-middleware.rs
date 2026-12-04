//! This example requires features: ["web", "memory"]
//!
//! # Multi-engine web middleware with iam-pdp
//!
//! This example shows how to wire three `IamEngine` instances into a web application:
//!
//! - `login_engine`  — accepts credentials (password or OTP), issues tokens
//! - `data_engine`   — validates tokens, enforces RBAC on documents
//! - `admin_engine`  — validates tokens, enforces ABAC on admin resources
//!
//! The engines are plain values: put them in an `Arc` and pass them to your middleware.
//! They hold no I/O handles, no background threads, no global state.
//!
//! ## What the library does
//! - Sequences calls to your trait implementations
//! - Emits audit events on every call
//!
//! ## What you do
//! - Implement the traits (here: the `memory` feature provides stubs)
//! - Write the HTTP middleware that extracts credentials/tokens from requests
//! - Return HTTP responses based on the engine's `Decision`
//!
//! Assurance-level enforcement on validated tokens (e.g. "admin requires AAL2") is
//! planned for roadmap phase D5 and is not shown here.
//!
//! Run with: `cargo run -p iam-pdp --example basic-web-middleware --features web,memory`

use iam_pdp::authz::{Decision, Effect};
use iam_pdp::memory::{
    MemoryAbacEngine, MemoryAuditLogger, MemoryAuthenticator, MemoryJwtIssuer, MemoryRbacEngine,
};
use iam_pdp::prelude::*;

/// Signing secret shared by the issuer (login engine) and the validators
/// (data and admin engines). In production: a real JWT library and key.
const TOKEN_SECRET: &str = "demo-secret";
const TOKEN_TTL_SECS: u64 = 900;

// ── Shared application state ──────────────────────────────────────────────────
//
// In a real axum / actix-web application you would put this in an `Arc<AppState>`
// and hand it to the router via `.with_state(state)`.
struct AppState {
    login_engine: IamEngine,
    data_engine: IamEngine,
    admin_engine: IamEngine,
}

fn build_app_state() -> Result<AppState, IamError> {
    // ── Login engine ──────────────────────────────────────────────────────────
    //
    // Accepts: password and OTP credentials.
    // Issues:  short-lived JWT-shaped tokens.
    //
    // In production, replace MemoryAuthenticator with an impl that checks your
    // user database (Postgres, LDAP, …), and MemoryJwtIssuer with a JWT issuer
    // backed by your signing key.
    let authenticator = MemoryAuthenticator::new();
    authenticator.add_user("alice", "hunter2")?;
    authenticator.add_user("bob", "correct-horse")?;
    authenticator.add_otp_code("alice", "123456")?;

    let login_engine = IamEngine::builder()
        .authenticator(authenticator)
        .token_issuer(MemoryJwtIssuer::new(TOKEN_SECRET, TOKEN_TTL_SECS))
        .audit(MemoryAuditLogger::new())
        .build();

    // ── Data engine ───────────────────────────────────────────────────────────
    //
    // Accepts:  bearer tokens issued by the login engine.
    // Enforces: RBAC — principals have roles, roles grant permissions.
    //
    // `MemoryRbacEngine` spells a permission `resource:action`. That is this backend's own
    // convention, not a rule of `iam-pdp`: `Permission` is the integrator's type.
    //
    // In production, back the RBAC engine with your roles/permissions store
    // (an `iam_pip::rbac::PolicyStore` implementation).
    let rbac = MemoryRbacEngine::new();
    rbac.assign_role("alice", "reader")?;
    rbac.assign_role("bob", "writer")?;
    rbac.add_permission("reader", "documents/report.pdf:read")?;
    rbac.add_permission("writer", "documents/report.pdf:write")?;
    rbac.set_parent("writer", "reader")?; // writers can also read

    let data_engine = IamEngine::builder()
        .token_validator(MemoryJwtIssuer::new(TOKEN_SECRET, TOKEN_TTL_SECS))
        .authorizer(rbac)
        .audit(MemoryAuditLogger::new())
        .build();

    // ── Admin engine ──────────────────────────────────────────────────────────
    //
    // Accepts:  bearer tokens issued by the login engine.
    // Enforces: ABAC. `MemoryAbacEngine` has no policies and denies everything;
    //           in production, plug in an engine that evaluates your policies.
    let admin_engine = IamEngine::builder()
        .token_validator(MemoryJwtIssuer::new(TOKEN_SECRET, TOKEN_TTL_SECS))
        .authorizer(MemoryAbacEngine)
        .audit(MemoryAuditLogger::new())
        .build();

    Ok(AppState {
        login_engine,
        data_engine,
        admin_engine,
    })
}

// ── HTTP handlers (framework-agnostic sketch) ─────────────────────────────────
//
// Each handler takes what your framework extracted from the request and returns
// what your framework turns into a response.

/// POST /login
///
/// What iam-pdp does here: Authenticator → TokenIssuer, plus audit events.
/// What you do: parse the HTTP body into a `Credential`, return the token.
fn handle_login(state: &AppState, credential: Credential) -> Result<String, IamError> {
    let token = state.login_engine.login(credential)?;
    Ok(token.raw)
}

/// Shared by every protected route: validate the bearer token, then authorize.
///
/// What iam-pdp does here: TokenValidator → Authorizer, plus audit events.
/// What you do: map `Err` to 401, `Deny` to 403, `Allow` to the real handler.
fn guard(
    engine: &IamEngine,
    auth_header: &str,
    resource: &str,
    action: &str,
) -> Result<Decision, IamError> {
    let raw_token = strip_bearer_prefix(auth_header)?;
    let ctx = engine.authenticate(raw_token)?;
    Ok(engine.authorize(&ctx, resource, action))
}

/// Strips the "Bearer " prefix from an Authorization header value.
/// This is application code, not part of iam-pdp.
fn strip_bearer_prefix(header: &str) -> Result<&str, IamError> {
    header
        .strip_prefix("Bearer ")
        .ok_or_else(|| IamError::InvalidCredential("missing Bearer prefix".into()))
}

fn print_decision(label: &str, decision: &Decision) {
    let verdict = match decision.effect {
        Effect::Allow => "ALLOW",
        Effect::Deny => "DENY",
    };
    println!(
        "{label}: {verdict} ({})",
        decision.reason.as_deref().unwrap_or("-")
    );
}

// ── Main — runs a demo scenario ───────────────────────────────────────────────

fn main() -> Result<(), IamError> {
    let state = build_app_state()?;

    println!("=== iam-pdp multi-engine demo ===\n");

    println!("--- 1. Password login ---");
    let alice = format!(
        "Bearer {}",
        handle_login(
            &state,
            Credential::Password {
                username: "alice".into(),
                password: "hunter2".into(),
            },
        )?
    );
    println!("alice logged in\n");

    println!("--- 2. Wrong password ---");
    match handle_login(
        &state,
        Credential::Password {
            username: "alice".into(),
            password: "wrong".into(),
        },
    ) {
        Err(e) => println!("rejected: {e}\n"),
        Ok(_) => println!("BUG: should have been rejected\n"),
    }

    println!("--- 3. OTP login ---");
    let alice_otp = format!(
        "Bearer {}",
        handle_login(
            &state,
            Credential::Otp {
                username: "alice".into(),
                code: "123456".into(),
            },
        )?
    );
    println!("alice logged in with OTP\n");

    println!("--- 4. RBAC on the data engine ---");
    let decision = guard(&state.data_engine, &alice, "documents/report.pdf", "read")?;
    print_decision("alice read", &decision);
    let decision = guard(&state.data_engine, &alice, "documents/report.pdf", "write")?;
    print_decision("alice write", &decision);

    let bob = format!(
        "Bearer {}",
        handle_login(
            &state,
            Credential::Password {
                username: "bob".into(),
                password: "correct-horse".into(),
            },
        )?
    );
    let decision = guard(&state.data_engine, &bob, "documents/report.pdf", "read")?;
    print_decision("bob read (inherited from reader)", &decision);
    println!();

    println!("--- 5. Tampered token ---");
    match guard(
        &state.data_engine,
        &format!("{alice}x"),
        "documents/report.pdf",
        "read",
    ) {
        Err(e) => println!("rejected: {e}\n"),
        Ok(_) => println!("BUG: should have been rejected\n"),
    }

    println!("--- 6. Admin engine (no ABAC policy loaded) ---");
    let decision = guard(&state.admin_engine, &alice_otp, "admin/users/bob", "delete")?;
    print_decision("alice delete user", &decision);

    println!("\n=== Demo complete ===");
    Ok(())
}
