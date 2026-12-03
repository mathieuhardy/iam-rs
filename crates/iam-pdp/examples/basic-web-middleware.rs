//! This example requires features: ["web", "memory"]
//!
//! # Multi-engine web middleware with iam-pdp
//!
//! This example shows how to wire three `IamEngine` instances into a web application:
//!
//! - `login_engine`  — accepts credentials, issues tokens (AAL1, password + TOTP)
//! - `data_engine`   — validates tokens, enforces RBAC on tenant data (AAL1)
//! - `admin_engine`  — validates tokens, enforces ABAC on admin resources (AAL2 required)
//!
//! The engines are plain values: clone them into `Arc` and pass them to your middleware.
//! They hold no I/O handles, no background threads, no global state.
//!
//! ## What the library does
//! - Sequences calls to your trait implementations
//! - Enforces the declared minimum assurance level before the authorizer is consulted
//! - Emits audit events on every call
//!
//! ## What you do
//! - Implement the traits (here: the `memory` feature provides stubs)
//! - Write the HTTP middleware that extracts credentials/tokens from requests
//! - Return HTTP responses based on the engine's `Decision`

// ── Imports ───────────────────────────────────────────────────────────────────
//
// In production you replace `memory::*` with your own implementations.
// The import paths reflect the planned module structure; adjust as the crate evolves.
use iam_pdp::memory::{
    // Authorization: in-memory RBAC and ABAC engines
    MemoryAbacAuthorizer,
    // Authentication: in-memory user store (password + deterministic TOTP)
    MemoryPasswordAuth,
    MemoryRbacAuthorizer,
    // Tokens: opaque-token store (no real JWT, suitable for tests only)
    MemoryTokenIssuer,
    MemoryTokenValidator,
    MemoryTotpAuth,
    // Audit: prints events to stdout
    StdoutAuditSink,
};
use iam_pdp::{
    AssuranceLevel, AuthContext, Credential, Decision, Effect, IamEngine, IamError, IssuedToken,
};

// ── Shared application state ──────────────────────────────────────────────────
//
// In a real axum / actix-web application you would put this in an `Arc<AppState>`
// and hand it to the router via `.with_state(state)`.
//
// Each engine is `Clone` (cloning is O(1); the trait objects live in `Arc` internally).
struct AppState {
    login_engine: IamEngine,
    data_engine: IamEngine,
    admin_engine: IamEngine,
}

fn build_app_state() -> AppState {
    // ── Login engine ──────────────────────────────────────────────────────────
    //
    // Accepts: password credentials (AAL1) and TOTP codes (upgrades to AAL2).
    // Issues:  short-lived opaque tokens via MemoryTokenIssuer.
    //
    // In production, replace MemoryPasswordAuth with an impl that checks your
    // user database (Postgres, LDAP, …), and MemoryTokenIssuer with a JWT
    // issuer backed by your signing key.
    let login_engine = IamEngine::builder()
        // Primary factor: username + password
        .authenticator(MemoryPasswordAuth::with_users(vec![
            ("alice", "$argon2id$v=19$…"), // pre-hashed; MemoryPasswordAuth compares directly
            ("bob", "$argon2id$v=19$…"),
        ]))
        // Second factor (optional, upgrades assurance to AAL2)
        .secondary_authenticator(MemoryTotpAuth::with_secrets(vec![
            ("alice", b"ALICE_TOTP_SECRET"),
            ("bob", b"BOB_TOTP_SECRET"),
        ]))
        // Token issuance
        .token_issuer(MemoryTokenIssuer::new())
        // Minimum assurance: AAL1 (password alone is sufficient to log in)
        .min_assurance(AssuranceLevel::Aal1)
        // Audit: every login attempt is printed to stdout
        .audit_sink(StdoutAuditSink::new())
        .build();

    // ── Data engine ───────────────────────────────────────────────────────────
    //
    // Accepts:  bearer tokens issued by the login engine.
    // Enforces: RBAC — roles are mapped to permissions, permissions gate resources.
    // Requires: AAL1 minimum.
    //
    // In production, replace MemoryTokenValidator with a JWT validator (verify
    // signature, expiry, audience), and MemoryRbacAuthorizer with one backed by
    // your roles/permissions store.
    let data_engine = IamEngine::builder()
        .token_validator(MemoryTokenValidator::new())
        .authorizer(MemoryRbacAuthorizer::with_policy(
            vec![
                // ("principal_id",   "role")
                ("alice", "reader"),
                ("bob", "writer"),
            ],
            vec![
                // ("role",   "resource_prefix", "action")
                ("reader", "documents/", "read"),
                ("writer", "documents/", "read"),
                ("writer", "documents/", "write"),
            ],
        ))
        .min_assurance(AssuranceLevel::Aal1)
        .audit_sink(StdoutAuditSink::new())
        .build();

    // ── Admin engine ──────────────────────────────────────────────────────────
    //
    // Accepts:  bearer tokens issued by the login engine.
    // Enforces: ABAC — attribute-based rules, evaluated against the request context.
    // Requires: AAL2 minimum. Any token with assurance < AAL2 is rejected
    //           before the authorizer is ever called.
    //
    // In production, replace MemoryAbacAuthorizer with one that evaluates your
    // policy documents (Rego / Cedar / custom DSL).
    let admin_engine = IamEngine::builder()
        .token_validator(MemoryTokenValidator::new())
        .authorizer(MemoryAbacAuthorizer::with_rules(vec![
            // Rule: allow if principal.role == "admin" AND resource.starts_with("admin/")
            iam_pdp::memory::AbacRule {
                attribute: "role",
                value: "admin",
                resource_prefix: "admin/",
                action: "*",
                effect: Effect::Allow,
            },
        ]))
        // AAL2: the token must have been issued after MFA verification
        .min_assurance(AssuranceLevel::Aal2)
        .audit_sink(StdoutAuditSink::new())
        .build();

    AppState {
        login_engine,
        data_engine,
        admin_engine,
    }
}

// ── HTTP middleware (pseudo-code, axum-style) ─────────────────────────────────
//
// What follows is not real axum code — it shows the shape of the integration.
// Replace the `todo!()` calls with your actual request/response handling.

/// POST /login
///
/// Extracts credentials from the request body, calls the login engine, and
/// returns the issued token.
///
/// What iam-pdp does here: sequences Authenticator → TokenIssuer, enforces
/// AAL1, emits an audit event.
/// What you do: parse the HTTP body, return the HTTP response.
fn handle_login(state: &AppState, body: &[u8]) -> Result<IssuedToken, IamError> {
    // 1. Parse credentials from the request body (your responsibility).
    let credential: Credential = todo!("deserialize body into Credential");

    // 2. Delegate to the login engine (library responsibility).
    //    Internally: authenticate(credential) → check assurance → issue_token(ctx)
    let token = state.login_engine.login(credential)?;

    // 3. Return the token to the caller (your responsibility).
    Ok(token)
}

/// GET /data/documents/{path}
///
/// Validates the bearer token from the Authorization header, checks RBAC,
/// and returns the resource if allowed.
///
/// What iam-pdp does here: TokenValidator → assurance check → Authorizer.
/// What you do: extract the header, serve the file, return the HTTP response.
fn handle_data_read(state: &AppState, auth_header: &str, path: &str) -> Result<Vec<u8>, IamError> {
    // 1. Extract the raw token from the Authorization header (your responsibility).
    let raw_token = strip_bearer_prefix(auth_header)?;

    // 2. Validate the token and recover the AuthContext (library responsibility).
    let ctx: AuthContext = state.data_engine.authenticate(raw_token)?;

    // 3. Check authorization (library responsibility).
    //    The engine calls your Authorizer implementation and returns a Decision.
    let decision: Decision = state.data_engine.authorize(&ctx, path, "read");

    if decision.effect == Effect::Deny {
        return Err(IamError::AccessDenied(
            decision.reason.unwrap_or_else(|| "policy denied".into()),
        ));
    }

    // 4. Serve the resource (your responsibility).
    let content: Vec<u8> = todo!("load resource from your data store");
    Ok(content)
}

/// DELETE /admin/users/{user_id}
///
/// Requires AAL2 (MFA). The admin engine rejects tokens with lower assurance
/// before the authorizer is consulted.
///
/// What iam-pdp does here: TokenValidator → AAL2 enforcement → ABAC Authorizer.
/// What you do: extract the header, perform the action, return the HTTP response.
fn handle_admin_delete_user(
    state: &AppState,
    auth_header: &str,
    user_id: &str,
) -> Result<(), IamError> {
    // 1. Extract token (your responsibility).
    let raw_token = strip_bearer_prefix(auth_header)?;

    // 2. Authenticate. If the token's AssuranceLevel < AAL2 the engine returns
    //    IamError::InsufficientAssurance here — no need to check manually.
    let ctx: AuthContext = state.admin_engine.authenticate(raw_token)?;

    // 3. Authorize against the ABAC policy (library responsibility).
    let resource = format!("admin/users/{}", user_id);
    let decision: Decision = state.admin_engine.authorize(&ctx, &resource, "delete");

    if decision.effect == Effect::Deny {
        return Err(IamError::AccessDenied(
            decision.reason.unwrap_or_else(|| "policy denied".into()),
        ));
    }

    // 4. Perform the administrative action (your responsibility).
    todo!("delete user from your user store");
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Strips the "Bearer " prefix from an Authorization header value.
/// This is application code, not part of iam-pdp.
fn strip_bearer_prefix(header: &str) -> Result<&str, IamError> {
    header
        .strip_prefix("Bearer ")
        .ok_or_else(|| IamError::InvalidCredential("missing Bearer prefix".into()))
}

// ── Main — wires everything together and runs a demo scenario ─────────────────

fn main() -> Result<(), IamError> {
    let state = build_app_state();

    println!("=== iam-pdp multi-engine demo ===\n");

    // ── Scenario 1: successful password login ─────────────────────────────────
    println!("--- Scenario 1: password login (AAL1) ---");
    let token = state.login_engine.login(Credential::Password {
        username: "alice".into(),
        password: "hunter2".into(),
    })?;
    println!(
        "Issued token: {} (type: {:?})\n",
        &token.raw[..8],
        token.token_type
    );

    // ── Scenario 2: read a document (RBAC, AAL1) ─────────────────────────────
    println!("--- Scenario 2: data read (RBAC, AAL1) ---");
    let ctx = state.data_engine.authenticate(&token.raw)?;
    let decision = state
        .data_engine
        .authorize(&ctx, "documents/report.pdf", "read");
    println!(
        "Read decision: {:?} — {:?}\n",
        decision.effect, decision.reason
    );

    // ── Scenario 3: attempt admin action without MFA (AAL1 token, AAL2 required) ──
    println!("--- Scenario 3: admin delete without MFA (should fail) ---");
    match state.admin_engine.authenticate(&token.raw) {
        Err(IamError::InsufficientAssurance { required, actual }) => {
            println!(
                "Correctly rejected: required {:?}, token carried {:?}\n",
                required, actual
            );
        }
        Ok(_) => println!("BUG: should have been rejected\n"),
        Err(e) => println!("Unexpected error: {}\n", e),
    }

    // ── Scenario 4: login with TOTP (AAL2) then admin action ─────────────────
    println!("--- Scenario 4: TOTP login (AAL2) then admin delete ---");
    let aal2_token = state.login_engine.login(Credential::Otp {
        username: "alice".into(),
        code: "123456".into(), // MemoryTotpAuth accepts any 6-digit code in tests
    })?;
    let admin_ctx = state.admin_engine.authenticate(&aal2_token.raw)?;
    let admin_decision = state
        .admin_engine
        .authorize(&admin_ctx, "admin/users/bob", "delete");
    println!(
        "Admin delete decision: {:?} — {:?}\n",
        admin_decision.effect, admin_decision.reason
    );

    println!("=== Demo complete ===");
    Ok(())
}
