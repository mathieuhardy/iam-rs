# OAuth 2.0

## What is it?

**OAuth 2.0** (RFC 6749) is a **delegated authorization** protocol. It allows an application (the
Client) to access protected resources on behalf of a user (the Resource Owner), without the user
having to share their credentials with the application.

OAuth 2.0 is often confused with authentication, but it is fundamentally an **authorization**
protocol: it answers "is this application allowed to access these resources?", not "who is this
user?". OpenID Connect (OIDC) adds the authentication layer on top of OAuth 2.0.

Published in 2012, OAuth 2.0 is now universally adopted (Google, Facebook, GitHub, Stripe, etc.).

## How does it work?

### The 4 OAuth 2.0 roles

- **Resource Owner**: the user who owns the resources.
- **Client**: the application that wants to access the resources.
- **Authorization Server (AS)**: issues tokens after authentication and consent.
- **Resource Server (RS)**: hosts the protected resources, verifies access tokens.

### Authorization Code Flow (recommended)

The main flow for web applications with a server backend.

```
User              Client App          Auth Server         Resource Server
  │                   │                    │                      │
  │  1. Click         │                    │                      │
  │  "Login with X"   │                    │                      │
  │ ─────────────────►│                    │                      │
  │                   │  2. Redirect       │                      │
  │                   │  to AS             │                      │
  │ ◄─────────────────│                    │                      │
  │                   │                    │                      │
  │  3. Login + Consent                   │                      │
  │ ──────────────────────────────────────►│                      │
  │                   │                    │                      │
  │  4. Redirect with code                │                      │
  │ ──────────────────►│◄──────────────────│                      │
  │                   │  code=abc123       │                      │
  │                   │                    │                      │
  │                   │  5. POST /token    │                      │
  │                   │  code=abc123       │                      │
  │                   │  client_secret=... │                      │
  │                   │ ──────────────────►│                      │
  │                   │                    │                      │
  │                   │  6. access_token,  │                      │
  │                   │     refresh_token  │                      │
  │                   │ ◄──────────────────│                      │
  │                   │                    │                      │
  │                   │  7. GET /api/data  │                      │
  │                   │  Bearer access_token                      │
  │                   │ ─────────────────────────────────────────►│
  │                   │                    │                      │
  │                   │  8. Data           │                      │
  │                   │ ◄─────────────────────────────────────────│
```

### PKCE (RFC 7636): protection for public clients

Public clients (SPAs, mobile applications) cannot keep a `client_secret` secret. PKCE (Proof Key for
Code Exchange) replaces the secret:

```
Client generates:
  code_verifier = random_bytes(32) → base64url → "dBjftJeZ4CVP..."
  code_challenge = BASE64URL(SHA256(code_verifier)) → "E9Melhoa2..."

Step 1 (Authorization Request):
  GET /authorize?
    response_type=code
    &code_challenge=E9Melhoa2...
    &code_challenge_method=S256
    &...

Step 2 (Token Request):
  POST /token
    code=abc123
    &code_verifier=dBjftJeZ4CVP...  ← the original secret
    
Auth Server verifies: SHA256(code_verifier) == code_challenge
→ guarantees that only the client that initiated the flow can exchange the code
```

**PKCE is mandatory** for all public clients and **recommended** for confidential clients.

### Client Credentials Flow

For machine-to-machine authentication (no user involved):

```
POST /token
  grant_type=client_credentials
  &client_id=my-service
  &client_secret=xxxx
  &scope=read:data

→ access_token (no refresh token)
```

### Device Code Flow (RFC 8628)

For browserless devices (TV, CLI, IoT):

```
Device → AS : POST /device/authorization
AS → Device : device_code, user_code, verification_uri

Device displays: "Go to https://example.com/activate, enter: ABCD-1234"

Polling:
  Device → AS : POST /token
                grant_type=urn:ietf:params:oauth:grant-type:device_code
                &device_code=...
  AS → Device : { error: "authorization_pending" }  ← while waiting
  
User activates on their phone:
  AS → Device : { access_token: "..." }  ← activated!
```

## What is it used for?

- **"Login with Google/GitHub/..."**: OAuth 2.0 + OIDC for social authentication.
- **Third-party API access**: an application accesses the user's Gmail emails.
- **Service-to-service**: Client Credentials Flow for microservices.
- **CLI tools**: Device Code Flow for command-line tools.

## Key terms

- **Authorization Code**: single-use code exchanged for tokens. Valid ~10 minutes.
- **Access Token**: short-lived token (15min-1h) presented to the Resource Server.
- **Refresh Token**: long-lived token (days/weeks) used to obtain a new access token.
- **Scope**: requested permission (e.g. `email`, `read:repos`, `openid`).
- **Redirect URI**: callback URL after authorization. Must be pre-registered.
- **State**: anti-CSRF parameter included in the authorization request.
- **PKCE**: anti-interception extension for public clients.

## Common problems and attacks

**CSRF on redirect_uri**: an attacker forges a callback request with their own code. Protection:
random `state` parameter and `HttpOnly` cookie.

**Token leakage in logs/referrer**: access tokens in URLs can leak. Always use fragments (`#`) or
POST to transmit tokens.

**Open redirect**: if `redirect_uri` is not strictly validated, an attacker can redirect to their
own site. Always validate `redirect_uri` against a strict allowlist.

**Refresh token rotation**: each use of the refresh token issues a new one. If the old one is
reused, the token family is revoked (theft detection).

## In iam-pdp

```rust
use iam_pdp::sso::oauth2::{
    OAuth2Provider, AuthorizationRequest, TokenRequest, TokenResponse,
};

// Generate the authorization link
let provider = engine.oauth2_provider("github");

let (auth_url, state, pkce_verifier) = provider
    .authorization_url(AuthorizationRequest {
        client_id: "my_app_client_id",
        redirect_uri: "https://app.example.com/callback",
        scope: vec!["read:user", "repo"],
        response_type: ResponseType::Code,
    })
    .await?;

// Store state and pkce_verifier in the session for the callback

// Callback: exchange the code for tokens
let tokens: TokenResponse = provider
    .exchange_code(TokenRequest {
        code: "auth_code_from_callback",
        redirect_uri: "https://app.example.com/callback",
        pkce_verifier,
    })
    .await?;

// tokens.access_token  → to call the GitHub API
// tokens.refresh_token → to renew
// tokens.id_token      → if scope openid (OIDC)

// Renewal
let new_tokens = provider
    .refresh_token(&tokens.refresh_token.unwrap())
    .await?;
```

## References

- [RFC 6749 — OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749)
- [RFC 7636 — PKCE](https://www.rfc-editor.org/rfc/rfc7636)
- [RFC 8628 — Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628)
- [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens](https://www.rfc-editor.org/rfc/rfc9068)
- [OAuth 2.0 Security Best Current Practice (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700)
- [oauth.net — OAuth Resources](https://oauth.net/2/)
