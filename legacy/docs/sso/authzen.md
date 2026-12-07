# OpenID AuthZEN

## What is it?

**OpenID AuthZEN** is a specification from the OpenID Foundation working group aiming to standardize
calls to **Policy Decision Points (PDP)**. Where OIDC/OAuth standardize authentication and
coarse-grained authorization delegation (scopes), AuthZEN standardizes **fine-grained
authorization** calls: "can this user perform this action on this resource right now?"

The problem AuthZEN solves: each PDP (OPA, OpenFGA, Cerbos, Topaz, etc.) exposes its own proprietary
API. Applications that want to switch PDPs or use several of them must adapt to each interface.
AuthZEN defines a common **Authorization API**.

The specification is being finalized (2024-2025) and is backed by Microsoft, Google, Authorizon, and
other major players.

## How does it work?

### Architecture

```
Application / PEP          Authorization API         PDP
(Middleware, App)          (AuthZEN standard)   (OPA, OpenFGA, 
      │                           │              Topaz, iam-pdp)
      │  POST /access/v1/check    │                    │
      │ ─────────────────────────►│ ──────────────────►│
      │                           │                    │
      │                           │  Decision          │
      │  { "decision": true }     │ ◄──────────────────│
      │ ◄─────────────────────────│                    │
```

### Request/Response Format

**Access check request:**

```http
POST /access/v1/check
Authorization: Bearer <service_token>
Content-Type: application/json

{
  "subject": {
    "type": "user",
    "id": "alice@example.com",
    "properties": {
      "roles": ["editor"],
      "department": "engineering"
    }
  },
  "resource": {
    "type": "document",
    "id": "doc-456",
    "properties": {
      "owner": "bob@example.com",
      "classification": "internal"
    }
  },
  "action": {
    "name": "document:write",
    "properties": {}
  },
  "context": {
    "time": "2024-12-01T10:30:00Z",
    "ip": "10.0.1.42",
    "environment": "production"
  }
}
```

**Response:**

```json
{
  "decision": true,
  "context": {
    "reason_admin": "Policy 'editor-write' matched",
    "id": "01HQKP7M5D..."
  }
}
```

**Batch check:**

```http
POST /access/v1/checks
{
  "checks": [
    {
      "subject": { "type": "user", "id": "alice" },
      "resource": { "type": "document", "id": "doc-1" },
      "action": { "name": "read" }
    },
    {
      "subject": { "type": "user", "id": "alice" },
      "resource": { "type": "document", "id": "doc-2" },
      "action": { "name": "write" }
    }
  ]
}

→ { "checks": [{"decision": true}, {"decision": false}] }
```

## What is it used for?

- **PDP interoperability**: switch authorization engines without changing the application.
- **Zero Trust**: applications check every access by calling an external central PDP.
- **SASE (Secure Access Service Edge)**: edge proxies call a PDP via AuthZEN.
- **Cloud-native authz**: clear separation between the application and the authorization logic.
- **Centralized audit**: all authorization decisions go through a central point.

## Key terms

- **Authorization API**: the API standardized by AuthZEN for PDP calls.
- **Subject**: the entity that wants to perform an action (user, service, device).
- **Resource**: the resource on which the action is attempted.
- **Action**: the requested operation (read, write, delete, custom-action).
- **Context**: environment information (time, IP, geolocation, risk score).
- **Decision**: boolean result (`true`/`false`), potentially enriched with obligations.
- **PDP (Policy Decision Point)**: the service that evaluates policies. iam-pdp is a PDP.
- **PEP (Policy Enforcement Point)**: the application that calls the PDP and enforces the decision.

## Difference from OAuth/OIDC

| Aspect              | OAuth 2.0 / OIDC          | AuthZEN                        |
|---------------------|---------------------------|--------------------------------|
| Goal                | Authentication / scopes   | Fine-grained authorization     |
| Granularity         | Scope (read:orders)       | Resource + Action + Context    |
| Timing              | At token issuance         | On every access                |
| Revocation          | Via token expiration       | Immediate (real-time decision)|
| Dynamism            | Low                       | High (real-time context)       |

## Comparison with XACML REST Profile

**XACML REST Profile**: also offers a REST API for PDPs, based on XACML (XML). Older and more
complex.

| Criterion      | XACML REST Profile    | AuthZEN               |
|----------------|-----------------------|-----------------------|
| Format         | XML or JSON (XACML)   | Plain JSON            |
| Complexity     | High                  | Low                   |
| Standard       | OASIS (2014)          | OpenID Foundation (2024)|
| Adoption       | Enterprise legacy     | Cloud-native (rising) |

## In iam-pdp

`iam-pdp` can be exposed as an AuthZEN-compatible PDP via a minimal HTTP wrapper (outside the scope
of the core itself):

```rust
use iam_pdp::{IamEngine, AuthContext, Decision};
use iam_pdp::authzen::{AuthZenRequest, AuthZenResponse, SubjectInfo, ResourceInfo, ActionInfo};

// AuthZEN handler (in the HTTP wrapper)
async fn authzen_check_handler(
    engine: Arc<IamEngine>,
    Json(req): Json<AuthZenRequest>,
) -> Json<AuthZenResponse> {
    // Build the context from the AuthZEN request
    let subject_ctx = engine
        .federation()
        .build_context_from_authzen_subject(&req.subject)
        .await
        .unwrap_or_default();

    let action = Action::from_authzen(&req.action);
    let resource = Resource::from_authzen(&req.resource);

    let decision = engine
        .authorize(&subject_ctx, &action, &resource)
        .await
        .unwrap_or(Decision::Deny { reason: DenyReason::Error });

    Json(AuthZenResponse {
        decision: matches!(decision, Decision::Allow { .. }),
        context: Some(serde_json::json!({
            "iam_pdp_version": env!("CARGO_PKG_VERSION"),
        })),
    })
}

// Expose the AuthZEN endpoint
Router::new()
    .route("/access/v1/check", post(authzen_check_handler))
    .route("/access/v1/checks", post(authzen_batch_check_handler))
    .layer(Extension(engine.clone()))
```

## References

- [OpenID AuthZEN Working Group](https://openid.net/wg/authzen/)
- [AuthZEN Specification (Draft)](https://openid.github.io/authzen/)
- [AuthZEN Interop Testing](https://authzen.authorizon.com/)
- [The State of Fine-Grained Authorization
  (2024)](https://www.osohq.com/post/state-of-authorization-2024)
- [XACML REST Profile — OASIS](https://docs.oasis-open.org/xacml/xacml-rest/v1.0/)
