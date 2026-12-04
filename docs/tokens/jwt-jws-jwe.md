# JWT, JWS and JWE

## What is it?

**JWT** (JSON Web Token, RFC 7519) is a compact format for transmitting information (claims) between
parties as a JSON object, Base64URL-encoded and optionally signed or encrypted.

The JOSE family (JavaScript Object Signing and Encryption) includes:
- **JWS** (JSON Web Signature, RFC 7515): signed JWT to guarantee integrity and authenticity.
- **JWE** (JSON Web Encryption, RFC 7516): encrypted JWT to guarantee confidentiality.
- **JWK** (JSON Web Key, RFC 7517): cryptographic key format.
- **JWA** (JSON Web Algorithms, RFC 7518): supported algorithms.

In practice, "JWT" almost always means a JWS: a signed (but not encrypted) token.

## How it works

### Structure of a JWT (JWS)

```
eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9
.eyJzdWIiOiJ1c2VyXzEyMyIsImlzcyI6Imh0dHBzOi8vYXV0aC5leGFtcGxlLmNvbSIsImV4cCI6MTcwMDAwMDAwMH0
.RXhhbXBsZVNpZ25hdHVyZQ

 ──────────────────────────  ───────────────────────────────────────────────────────────  ────────────────────
         Header (Base64URL)                       Payload (Base64URL)                   Signature (Base64URL)
```

**Header:**
```json
{
  "alg": "RS256",
  "typ": "JWT"
}
```

**Payload (claims):**
```json
{
  "sub": "user_123",
  "iss": "https://auth.example.com",
  "aud": "https://api.example.com",
  "exp": 1700000000,
  "iat": 1699996400,
  "jti": "a1b2c3d4-unique-id",
  "nbf": 1699996400,
  "name": "Alice Dupont",
  "email": "alice@example.com",
  "roles": ["admin", "user"]
}
```

**Signature:**
```
RS256: RSA_PKCS1v15_SHA256(
    base64url(header) + "." + base64url(payload),
    private_key
)
```

### Standard claims (RFC 7519)

| Claim | Full name            | Description                               |
|-------|----------------------|-------------------------------------------|
| `sub` | Subject              | Subject identifier (user)                 |
| `iss` | Issuer               | Token issuer (IdP URL)                    |
| `aud` | Audience             | Intended recipient(s) of the token        |
| `exp` | Expiration Time      | Unix expiration timestamp                 |
| `iat` | Issued At            | Unix issuance timestamp                   |
| `nbf` | Not Before           | Token invalid before this timestamp       |
| `jti` | JWT ID               | Unique token identifier (revocation)      |

### JWS algorithms

Asymmetric, elliptic curve — prefer these:

- **`EdDSA`** (Ed25519) — the fastest and most secure of the set.
- **`ES256`** (ECDSA P-256) — excellent and compact. The recommended default.
- **`ES384`** (ECDSA P-384) — very high security, for high-security ECC deployments.

Asymmetric, RSA — for interoperability:

- **`PS256`** (RSA-PSS) — stronger padding than the `RS*` family, FIPS-approved. Prefer it to
  `RS256` when RSA is required.
- **`RS256`** (RSA-SHA256) — good, and what OIDC interoperability usually demands.
- **`RS384`** (RSA-SHA384) — stronger, for high-security RSA.

Symmetric:

- **`HS256`** (HMAC-SHA256) — one shared secret, so every verifier can also mint tokens. Only use
  it when that is acceptable.

**Recommendation**: prefer `ES256` or `EdDSA`. `RS256` for maximum compatibility.

### JWE (encrypted JWT)

JWE has a 5-part structure:

```
header.encrypted_key.iv.ciphertext.tag

Content Encryption Key (CEK) encryption algorithms:
  RSA-OAEP         → CEK encrypted with an RSA public key
  ECDH-ES          → CEK derived via ECDH (no encrypted_key)
  AES-KW           → CEK wrapped with a symmetric AES key

Content encryption algorithms (enc):
  A256GCM          → AES-256-GCM (recommended)
  A128CBC-HS256    → AES-128-CBC + HMAC-SHA256
```

## What is it used for?

- **OAuth 2.0 access tokens**: sent to the Resource Server to verify permissions.
- **OIDC ID tokens**: sent to the client to learn the user's identity.
- **Stateless APIs**: the server verifies the JWT without consulting a session in the database.
- **Service-to-service**: microservices exchange signed JWTs as proof of identity.

## Known security issues

### Algorithm confusion: alg:none

A JWT with `"alg": "none"` should have no signature. Vulnerable implementations accepted these
tokens without verification.

**Protection**: always explicitly specify the expected algorithm on the server side. Never read the
algorithm from the token header to decide how to verify it.

### RS256 → HS256 key confusion

If a server verifies HMAC-SHA256 with its known RSA public key, an attacker can forge a token signed
with `"alg": "HS256"` and the public key as the HMAC secret.

**Protection**: as above — the verification algorithm is fixed on the server side, not read from the
token.

### No native revocation

A valid JWT remains valid until it expires. To revoke a token, you need to:
- Maintain a blocklist of revoked `jti` values (I/O cost)
- Use very short-lived tokens (5-15 minutes) + refresh tokens

## Best practices

- **Short lifetime**: access tokens of 5-15 minutes.
- **Key rotation**: publish keys via a JWKS endpoint, rotate regularly.
- **Strict validation**: always check `iss`, `aud`, `exp`, `nbf`.
- **JTI for revocation**: store revoked JTIs in a cache (Redis) for their remaining lifetime.
- **Do not store secrets in the payload**: the payload is readable without a key.
- **Use JWE if confidentiality is required**: a standard JWT (JWS) is not encrypted.

## In iam-pdp

```rust
use iam_pdp::tokens::jwt::{
    JwtIssuer, JwtValidator, JwtClaims, SigningAlgorithm,
};
use iam_pdp::Credential;

// Issuer configuration
let issuer = JwtIssuer::builder()
    .algorithm(SigningAlgorithm::Es256)
    .private_key_pem(include_str!("../keys/private.pem"))
    .issuer("https://auth.example.com")
    .default_lifetime(Duration::from_secs(900))  // 15 minutes
    .build()?;

// Issue an access token
let claims = JwtClaims::builder()
    .subject("user_123")
    .audience("https://api.example.com")
    .add_claim("roles", json!(["admin"]))
    .add_claim("email", json!("alice@example.com"))
    .build();

let token: String = issuer.sign(claims)?;

// Validate a token (Resource Server side)
let validator = JwtValidator::builder()
    // Public key or JWKS URL
    .jwks_url("https://auth.example.com/.well-known/jwks.json")
    .expected_issuer("https://auth.example.com")
    .expected_audience("https://api.example.com")
    // Algorithm fixed on the server side (not read from the header)
    .expected_algorithm(SigningAlgorithm::Es256)
    .build()?;

let credential = Credential::BearerToken(token);
let ctx: AuthContext = engine.authenticate(credential).await?;
// Full validation: signature, exp, iss, aud, nbf
```

## References

- [RFC 7519 — JWT](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 7515 — JWS](https://www.rfc-editor.org/rfc/rfc7515)
- [RFC 7516 — JWE](https://www.rfc-editor.org/rfc/rfc7516)
- [RFC 7517 — JWK](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7518 — JWA](https://www.rfc-editor.org/rfc/rfc7518)
- [jwt.io — Debugger and libraries](https://jwt.io/)
- [OWASP — JSON Web Token Cheat
  Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
