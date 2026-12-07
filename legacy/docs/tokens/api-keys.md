# API Keys

## What is it?

An **API key** is a simple, opaque authentication token, usually a long random string, used to
identify and authenticate a client or application to an API. Unlike OAuth tokens, API keys are not
tied to a human user but to an **application or a service**.

API keys are popular for their simplicity: no OAuth flow to implement, no expiration handled by the
client, just a single value to include in the HTTP headers.

## How it works

### Generation

An API key must be generated with enough entropy to be unpredictable. Best practices:

```
Recommended minimum entropy: 128 bits = 16 bytes

Recommended readable format:
  ak_live_<base62(random_32_bytes)>

Examples:
  ak_live_xK8mN3pQr7vZ2sY9...  ← readable prefix + entropy
  sk_test_1234567890abcdef...   ← Stripe-style
  ghp_xxxxxxxxxxxxxxxxxxxx      ← GitHub Personal Access Token
```

**Why a prefix?**
- Quick identification of the key type (live/test, service)
- Secret scanning tools (GitHub, truffleHog) can detect known patterns
- Eases support (the user can share the first 10 characters)

**Base62 vs hex**: Base62 (a-z, A-Z, 0-9) is more compact than hex for the same entropy, and is
URL-safe without encoding.

### Storage: hash in the DB

An API key must never be stored in plain text in the database. If the DB is compromised, all the
keys would be exposed.

**Correct method**:

```
1. Generation:
   raw_key = "ak_live_" + base62(random_bytes(32))
   key_hash = SHA256(raw_key)           ← or BLAKE3 for speed
   key_prefix = raw_key[0..12]          ← for identification without the full hash
   
   store(KeyRecord {
       id,
       hash: key_hash,
       prefix: key_prefix,       ← "ak_live_xK8mN"
       scopes: [...],
       created_at,
       last_used_at,
       expires_at: Option<DateTime>,
   })
   
   display_once(raw_key)         ← shown only once to the user

2. Verification:
   incoming_key = req.headers["X-API-Key"]
   hash = SHA256(incoming_key)
   record = db.find_by_hash(hash)   ← index on the hash
   if record.is_some() && !record.expired() { OK }
```

**Why not bcrypt/Argon2 for API keys?** Unlike human passwords, API keys have enough entropy to
resist brute force without key stretching. SHA-256 (or BLAKE3) is sufficient and much faster, which
matters when verifying thousands of requests per second.

### Scopes and permissions

API keys should have **scopes** limiting their capabilities:

```json
{
  "id": "key_123",
  "prefix": "ak_live_xK8mN",
  "scopes": [
    "read:orders",
    "write:orders",
    "read:products"
  ],
  "rate_limit": {
    "requests_per_minute": 1000,
    "burst": 100
  }
}
```

Authorization combines the key's identity with its scopes and the usual RBAC/ABAC policies.

### Rotation and revocation

- **Immediate revocation**: delete or disable the record in the DB. The next request with this key
  will be rejected.
- **Rotation**: create a new key, leave the old one valid for a grace period (overlap), then revoke
  the old one.
- **Automatic expiration**: some keys have an expiration date (`expires_at`).

### Rate limiting per API key

Rate limiting is ideally done per `key_id` rather than per IP (an application may use several IPs
via a NAT pool):

```
Redis: INCR "rate:{key_id}:{window}"   EXPIRE "rate:{key_id}:{window}" 60
       If count > limit → 429 Too Many Requests
```

## What is it used for?

- **Application authentication**: a mobile application or a backend service identifies itself with
  its key.
- **Public APIs**: Stripe, GitHub, OpenAI use this pattern for their APIs.
- **Webhooks**: verification that the webhook really comes from the expected source (HMAC on the
  payload).
- **Programmatic access**: a user creates a key to access the API from scripts.

## Key terms

- **API key**: opaque token identifying an application.
- **Key prefix**: visible part of the key used for identification without revealing the entire key.
- **Scope**: permission explicitly granted to a key.
- **Service account**: technical (non-human) account associated with an API key.
- **Key rotation**: process of replacing a key with a new one.
- **Rate limiting**: limiting the number of requests per unit of time.
- **Key hash**: SHA-256 hash of the key stored in the DB in place of the raw key.

## Difference from OAuth tokens

| Criterion             | API Key                    | OAuth Access Token         |
|-----------------------|----------------------------|----------------------------|
| Tied to               | Application                | User + Application         |
| Lifetime              | Long (months/years)        | Short (minutes/hours)      |
| Revocation            | By the admin               | By the user or admin       |
| Delegation            | No                         | Yes (on behalf of the user)|
| Rotation              | Manual                     | Via refresh token          |
| Protocol              | Simple (header)            | OAuth 2.0 flow             |
| Client-side expiration| Non-standard               | `exp` in the JWT           |

## In iam-pdp

```rust
use iam_pdp::tokens::api_key::{
    ApiKeyManager, ApiKeyConfig, ApiKeyRecord, Scope,
};
use iam_pdp::Credential;

// Configuration
let api_key_manager = ApiKeyManager::builder()
    .store(Arc::new(pg_api_key_store))
    .hasher(KeyHasher::Blake3)      // fast, sufficient for high-entropy keys
    .prefix("ak_live_")
    .entropy_bytes(32)              // 256 bits
    .build();

// Creating a new API key
let (raw_key, record) = api_key_manager
    .create_key(CreateKeyRequest {
        service_account_id: "svc-orders-processor".into(),
        name: "Orders Service Production Key".to_string(),
        scopes: vec![
            Scope::new("read:orders"),
            Scope::new("write:orders"),
        ],
        expires_at: Some(Utc::now() + Duration::days(365)),
        rate_limit: Some(RateLimit {
            requests_per_minute: 500,
        }),
    })
    .await?;

// raw_key is shown to the user ONLY ONCE
// The stored record contains only the hash

// Authentication with an API key
let credential = Credential::ApiKey(raw_key.clone());
let ctx = engine.authenticate(credential).await?;

// ctx.subject() → "svc-orders-processor"
// ctx.scopes()  → ["read:orders", "write:orders"]
// ctx.assurance_level() → AssuranceLevel::Aal1

// Revocation
api_key_manager.revoke_key(&record.id).await?;

// Rotation (create a new one, invalidate the old one)
let (new_raw_key, _) = api_key_manager
    .rotate_key(&record.id, RotateOptions {
        grace_period: Duration::hours(24),  // old key still valid for 24h
    })
    .await?;
```

## References

- [OWASP — API Security Top 10: Broken Authentication](https://owasp.org/www-project-api-security/)
- [Stripe — API Keys](https://stripe.com/docs/keys)
- [GitHub — Personal Access
  Tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/creating-a-personal-access-token)
- [Google — API Key Best
  Practices](https://cloud.google.com/docs/authentication/api-keys-best-practices)
