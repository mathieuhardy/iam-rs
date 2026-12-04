# OpenID Connect (OIDC)

## What is it?

**OpenID Connect 1.0** is an **identity** layer built on top of OAuth 2.0. Where OAuth 2.0 answers
"can this application access these resources?", OIDC answers "who is this user?".

OIDC was published by the OpenID Foundation in 2014 and has become the modern authentication
standard for the web. It is used by Google, Microsoft, Apple, Okta, Auth0 and practically all modern
Identity Providers (IdP).

OIDC adds the following to OAuth 2.0:
1. An **ID Token** (JWT) containing the user's identity information.
2. A **UserInfo endpoint** to retrieve additional claims.
3. A **Discovery endpoint** for auto-configuration.
4. **Session management** and **logout** mechanisms.

## How does it work?

### ID Token

The ID Token is a JWT signed by the IdP, containing the user's identity information:

```json
{
  "iss": "https://accounts.google.com",
  "sub": "110169484474386276334",
  "aud": "812741506391.apps.googleusercontent.com",
  "exp": 1700000000,
  "iat": 1699996400,
  "auth_time": 1699996300,
  "nonce": "0394852-3190485-2490358",
  "name": "Alice Dupont",
  "given_name": "Alice",
  "family_name": "Dupont",
  "email": "alice@example.com",
  "email_verified": true,
  "picture": "https://lh3.googleusercontent.com/...",
  "locale": "fr",
  "amr": ["pwd", "totp"],
  "acr": "urn:mace:incommon:iap:silver"
}
```

### Standard OIDC claims

| Claim           | Description                                               |
|-----------------|-----------------------------------------------------------|
| `sub`           | Subject: unique and stable user identifier                |
| `iss`           | Issuer: IdP URL (must match Discovery)                    |
| `aud`           | Audience: the application's `client_id`                   |
| `exp`           | ID Token expiration                                       |
| `iat`           | Issued-at time                                            |
| `auth_time`     | Authentication time (differs from iat with SSO)           |
| `nonce`         | Anti-replay: value included in the auth request           |
| `amr`           | Authentication Methods References (pwd, otp, hwk...)      |
| `acr`           | Authentication Context Class Reference (AAL level)        |
| `name`          | Full name                                                 |
| `email`         | Email address                                             |
| `email_verified`| The email has been verified by the IdP                    |

### Discovery: /.well-known/openid-configuration

OIDC clients configure themselves automatically via the Discovery endpoint:

```
GET https://auth.example.com/.well-known/openid-configuration

{
  "issuer": "https://auth.example.com",
  "authorization_endpoint": "https://auth.example.com/oauth/authorize",
  "token_endpoint": "https://auth.example.com/oauth/token",
  "userinfo_endpoint": "https://auth.example.com/oauth/userinfo",
  "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
  "response_types_supported": ["code", "token", "id_token"],
  "subject_types_supported": ["public", "pairwise"],
  "id_token_signing_alg_values_supported": ["RS256", "ES256"],
  "scopes_supported": ["openid", "email", "profile", "address"],
  "claims_supported": ["sub", "iss", "name", "email", ...],
  "end_session_endpoint": "https://auth.example.com/oauth/logout"
}
```

### Recommended flow: Authorization Code + PKCE

```
Client App                    OIDC Provider
    │                               │
    │  GET /authorize?              │
    │    response_type=code         │
    │    &client_id=...             │
    │    &scope=openid email profile│
    │    &nonce=xyz789              │
    │    &code_challenge=...        │
    │ ─────────────────────────────►│
    │                               │  Authentication
    │                               │  + Consent
    │  GET /callback?code=abc       │
    │ ◄─────────────────────────────│
    │                               │
    │  POST /token                  │
    │    code=abc                   │
    │    &code_verifier=...         │
    │ ─────────────────────────────►│
    │                               │
    │  {                            │
    │    "access_token": "...",     │
    │    "id_token": "eyJ...",      │  ← identity JWT
    │    "refresh_token": "...",    │
    │    "token_type": "Bearer",    │
    │    "expires_in": 3600         │
    │  }                            │
    │ ◄─────────────────────────────│
    │                               │
    │  Verify the ID Token:         │
    │  1. Signature (JWKS)          │
    │  2. iss == provider            │
    │  3. aud == client_id          │
    │  4. exp not expired           │
    │  5. nonce == sent_nonce       │
```

### Implicit Flow (deprecated)

The Implicit Flow returned tokens directly in the URL fragment (`#`) after authorization, without a
code exchange. It is **deprecated** in the OAuth 2.0 Security BCP because tokens in the URL are
exposed to browser history, server logs, and referrers.

**Do not use** for new projects. Use Authorization Code + PKCE.

### Session Management and Logout

**RP-Initiated Logout**: the application initiates logout from the IdP.

```
GET https://auth.example.com/logout?
  post_logout_redirect_uri=https://app.example.com/logged-out
  &id_token_hint=eyJ...
  &state=abc123
```

**BackChannel Logout** (OIDC BackChannel Logout 1.0): the IdP notifies applications of a logout via
a backend-to-backend HTTP call, without browser redirection. Useful for SSO where logging out of one
app must log out of all of them.

```
IdP → App Backend :
  POST /backchannel-logout
  Content-Type: application/x-www-form-urlencoded
  
  logout_token=eyJ...  ← JWT signed by the IdP with { "sid", "sub", "events" }
```

## What is it used for?

- **SSO (Single Sign-On)**: a single login for multiple applications.
- **Social login**: "Sign in with Google/Microsoft/Apple".
- **Identity federation**: an organization delegates authentication to an external IdP (Okta, Azure
  AD, Keycloak).
- **B2B**: let enterprise customers sign in with their own IdP.

## Key terms

- **IdP (Identity Provider)**: issues identities. Google, Microsoft, Okta, Keycloak.
- **RP (Relying Party)**: the application that trusts the IdP.
- **ID Token**: JWT containing the user's identity. To be verified, not used as an access token.
- **UserInfo Endpoint**: REST endpoint protected by the access token, returning the user's claims.
- **Nonce**: random value included in the authorization request and in the ID Token. Protects
  against replay attacks.
- **Subject Type**: `public` (same `sub` for all clients) or `pairwise` (different sub per client,
  for privacy).

## In iam-pdp

```rust
use iam_pdp::sso::oidc::{OidcProvider, OidcConfig, IdTokenClaims};

// Configuration from the Discovery endpoint
let oidc = engine
    .oidc_provider_from_discovery("https://accounts.google.com")
    .await?;

// Or manual configuration
let oidc_config = OidcConfig {
    issuer: "https://auth.example.com".to_string(),
    client_id: "my_app".to_string(),
    client_secret: Some("secret".to_string()),
    redirect_uri: "https://app.example.com/callback".to_string(),
    scopes: vec!["openid", "email", "profile"],
};

// Generate the authorization URL
let (auth_url, state, pkce_verifier, nonce) = oidc
    .authorization_url()
    .await?;

// After callback: validate the ID Token
let id_token_claims: IdTokenClaims = oidc
    .complete_authentication(CallbackParams {
        code: "auth_code",
        state: "state_from_callback",
        expected_state: &stored_state,
        expected_nonce: &stored_nonce,
        pkce_verifier: &stored_pkce_verifier,
    })
    .await?;

// id_token_claims.sub     → "110169484474386276334"
// id_token_claims.email   → Some("alice@example.com")
// id_token_claims.amr     → ["pwd", "totp"]

// Create an AuthContext from the OIDC claims
let ctx = engine
    .federation()
    .create_context_from_oidc_claims(id_token_claims, &oidc_config)
    .await?;
```

## References

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [OpenID Connect BackChannel Logout
  1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [RFC 6749 — OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749)
- [OAuth 2.0 Security BCP (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700)
