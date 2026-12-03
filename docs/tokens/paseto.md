# PASETO: Platform-Agnostic SEcurity TOkens

## What is it?

**PASETO** (Platform-Agnostic SEcurity TOkens) is a security token format designed as an alternative to JWT, in response to JWT's many security problems. It was created by Scott Arciszewski in 2018 and is now maintained by the PASETO community.

The fundamental problem with JWT is that the `"alg"` header is controlled by the issuer (or worse, the attacker). This has led to several classes of vulnerabilities:
- `"alg": "none"` — no signature required
- RS256 → HS256 downgrade with the public key as the secret
- Weak or experimental algorithms accepted

PASETO solves this by **eliminating algorithmic flexibility**: each PASETO version uses fixed, proven algorithms, with no `alg` header.

## How it works

### Format

```
version.purpose.payload[.footer]

Examples:
  v4.public.eyJkYXRhIjoiaGVsbG8ifQ....(signature)
  v4.local.AXo0ZP_GqzNqTGqP...(ciphertext).(optional footer)
```

- **version**: `v1`, `v2`, `v3`, `v4` (v4 recommended)
- **purpose**: `public` (signed) or `local` (encrypted)
- **payload**: encoded data
- **footer**: unencrypted but authenticated metadata (optional)

### Versions and algorithms

| Version | Purpose  | Signature/encryption algorithm              | Status      |
|---------|----------|---------------------------------------------|-------------|
| v1      | public   | RSA-PSS with SHA-384                        | Legacy      |
| v1      | local    | AES-256-CTR + HMAC-SHA-384                  | Legacy      |
| v2      | public   | Ed25519 (libsodium)                         | Stable      |
| v2      | local    | XChaCha20-Poly1305                          | Stable      |
| v3      | public   | ECDSA P-384 with SHA-384 (FIPS-compatible)  | Stable      |
| v3      | local    | AES-256-CTR + HMAC-SHA-384 (FIPS-compat.)   | Stable      |
| v4      | public   | Ed25519                                     | **Recommended** |
| v4      | local    | XChaCha20-Poly1305 (BLAKE2b for key)        | **Recommended** |

### Purpose: local vs public

**`public`** (signed, not encrypted): the payload is readable by everyone, but integrity is guaranteed by the signature. Equivalent to JWS.

```
v4.public token:
  payload = Base64URL(json_message)
  signature = Ed25519.sign(
    "v4.public." || Base64URL(payload) || "\0" || footer,
    private_key
  )
  token = "v4.public." || Base64URL(payload || signature) || "." || Base64URL(footer)
```

**`local`** (encrypted): the payload is encrypted, only the holder of the symmetric key can read it. Equivalent to JWE.

```
v4.local token:
  nonce = random(32 bytes)
  key = BLAKE2b(key || nonce, 56 bytes)  → encryption_key (32) + auth_key (24)
  ciphertext = XChaCha20(message, encryption_key, nonce[0:24])
  mac = BLAKE2b(
    "v4.local." || Base64URL(nonce) || ciphertext || footer,
    auth_key
  )
  token = "v4.local." || Base64URL(nonce || ciphertext || mac) || "." || Base64URL(footer)
```

### PASETO claims

PASETO defines registered claims similar to JWT:

| Claim | Meaning              |
|-------|----------------------|
| `iss` | Issuer               |
| `sub` | Subject              |
| `aud` | Audience             |
| `exp` | Expiration (RFC 3339)|
| `nbf` | Not Before           |
| `iat` | Issued At            |
| `jti` | Token ID             |

Timestamps use RFC 3339 (ISO 8601) rather than Unix integers, which avoids ambiguities.

## What is it used for?

- Drop-in replacement for JWT in systems where security is the priority.
- Systems where FIPS compliance is required (v3 with P-384 and AES).
- Applications wanting to eliminate every class of algorithm-related vulnerability.
- Local (encrypted) tokens to transmit confidential data client-side.

## No downgrade attack

The main reason to prefer PASETO:

```
JWT:
  Header: {"alg": "RS256"}  ← read from the token = attacker can modify it
  → if the server accepts "HS256", attack possible

PASETO v4:
  "v4.public."  ← part of the token = the algorithm is implicit
  → Always Ed25519. No negotiation, no downgrade.
```

## Comparison with JWT

| Criterion              | JWT (JWS/JWE)              | PASETO v4                  |
|------------------------|----------------------------|----------------------------|
| Algorithm              | Specified in the header    | Implicit to the version    |
| Downgrade attack       | Possible                   | Impossible                 |
| `alg: none`            | Known vulnerability        | Does not exist             |
| Interoperability       | Very high                  | Growing                    |
| Library support        | Universal                  | Good but not universal     |
| OIDC / OAuth           | Standard                   | Non-standard (not yet)     |
| Algorithm flexibility  | Yes (risk)                 | No (feature)               |
| Native encryption      | Via JWE (complex)          | Via local (simple)         |

**Conclusion**: if interoperability with standard OIDC/OAuth is required, JWT is unavoidable. For internal tokens, PASETO is preferable.

## In iam-pdp

```rust
use iam_pdp::tokens::paseto::{
    PasetoIssuer, PasetoValidator, PasetoClaims, PasetoVersion, PasetoPurpose,
};

// Signed (public) token with v4
let issuer = PasetoIssuer::builder()
    .version(PasetoVersion::V4)
    .purpose(PasetoPurpose::Public)
    .private_key(ed25519_private_key)
    .issuer("https://auth.example.com")
    .build()?;

let claims = PasetoClaims::builder()
    .subject("user_123")
    .audience("https://api.example.com")
    .expiration(Utc::now() + Duration::minutes(15))
    .add("roles", json!(["admin"]))
    .build();

let token: String = issuer.sign(&claims)?;
// "v4.public.eyJyb2xlcyI6..."

// Encrypted (local) token for confidential data
let local_issuer = PasetoIssuer::builder()
    .version(PasetoVersion::V4)
    .purpose(PasetoPurpose::Local)
    .symmetric_key(aes_key_32bytes)
    .build()?;

let encrypted_token: String = local_issuer.encrypt(&claims)?;
// "v4.local.AXo0ZP..."

// Validation
let validator = PasetoValidator::builder()
    .version(PasetoVersion::V4)
    .purpose(PasetoPurpose::Public)
    .public_key(ed25519_public_key)
    .expected_issuer("https://auth.example.com")
    .expected_audience("https://api.example.com")
    .build()?;

let credential = Credential::BearerToken(token);
let ctx = engine.authenticate(credential).await?;
```

## References

- [PASETO Specification](https://paseto.io/rfc/)
- [IETF Draft — PASETO](https://datatracker.ietf.org/doc/draft-paragon-paseto-rfc/)
- [paseto.io — Official site](https://paseto.io/)
- [Paragon Initiative Enterprises — PASETO](https://github.com/paragonie/paseto)
- [paseto-rs — Rust crate](https://crates.io/crates/pasetors)
