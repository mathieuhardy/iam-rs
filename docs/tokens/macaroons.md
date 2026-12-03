# Macaroons: tokens with delegation and attenuation

## What is it?

**Macaroons** are a type of authorization token invented by Google in 2014 (paper "Macaroons: Cookies with Contextual Caveats"). They provide two unique features that are impossible with JWT or classic sessions:

1. **Attenuation**: the holder of a token can restrict it before delegating it. They cannot broaden its permissions.
2. **Delegation**: restricted access can be delegated to a third party without involving the authorization server.

The metaphor: macaroons are cakes that can be stacked. Each layer adds a restriction. You can give someone a "trimmed" macaroon that gives them only a subset of what you have.

## How it works

### Structure: root + caveats

A macaroon is composed of:
- An **identifier** (ID): identifies the resource or the initial permissions.
- A **location** (optional): URL of the service that issued it.
- A chain of **caveats**: restrictions added successively.
- An **HMAC signature**: computed in a chained fashion.

```
Initial macaroon (issued by the server):
  id:        "account=12345&perms=rw"
  caveats:   []
  signature: HMAC(root_secret, id)

After attenuation by the holder:
  id:        "account=12345&perms=rw"
  caveats:   ["time < 2024-12-31", "ip in 192.168.1.0/24"]
  signature: HMAC(HMAC(previous_sig, caveat1), caveat2)
```

### HMAC chaining

The signature is chained: each caveat is incorporated into the signature via a successive HMAC.

```
sig0 = HMAC(root_key, id)
sig1 = HMAC(sig0, caveat1)    ← "time < 2024-12-31"
sig2 = HMAC(sig1, caveat2)    ← "ip in 192.168.1.0/24"
macaroon.signature = sig2
```

**Key property**: the server can verify the final signature by recomputing the chain from the root secret. An attacker cannot forge a new caveat without knowing the intermediate signature.

**Attenuation is one-way**: caveats (restrictions) can be added but not removed. If you have a "read-only" token, you cannot turn it into a "read-write" one.

### First-party vs Third-party caveats

**First-party caveats**: directly verifiable by the receiving server.

```
caveats:
  - "time < 2024-12-31T23:59:59Z"    ← the server checks the time
  - "ip = 10.0.0.1"                  ← the server checks the request IP
  - "user = alice"                    ← the server checks the identity
```

**Third-party caveats**: delegate verification to a trusted third party (another service).

```
caveats:
  - {
      location: "https://auth.example.com/verify",
      id: "encrypted_condition_opaque",   ← encrypted for the third party
      vid: "encrypted_root_key_for_third_party"
    }
```

The holder must obtain a **discharge macaroon** from `auth.example.com` proving that the condition is met, and present it together with the main macaroon.

### Delegation flow

```
Server                     Alice                     Bob
   │                          │                        │
   │  Issues macaroon(rw)     │                        │
   │ ───────────────────────► │                        │
   │                          │                        │
   │                          │  Attenuates:           │
   │                          │  macaroon(rw) →        │
   │                          │  macaroon(read-only,   │
   │                          │  time<2024-12-31)      │
   │                          │                        │
   │                          │  Gives to Bob          │
   │                          │ ─────────────────────► │
   │                          │                        │
   │                          │  Bob uses the token    │
   │ ◄──────────────────────────────────────────────── │
   │  Verification:           │                        │
   │  1. Recompute HMAC chain │                        │
   │  2. Check caveats        │                        │
   │     (read-only: OK,      │                        │
   │      time: still valid)  │                        │
   │  3. Allow                │                        │
   │ ───────────────────────────────────────────────► │
```

## What is it used for?

- **Temporary delegation**: give access to a file for 1 hour without revoking your own access.
- **Permissions on sub-resources**: "access to the /photos folder only" derived from full access.
- **Access from subsystems**: a service A delegates restricted access to service B without calling the auth server.
- **APIs with execution context**: include environment constraints (IP, time, service).

## Key terms

- **Caveat**: restriction added to a macaroon. Can only add restrictions, never broaden them.
- **Attenuation**: process of adding caveats to restrict permissions before delegation.
- **Delegation**: transfer of a (sub-)token to another principal.
- **Discharge macaroon**: macaroon issued by a third party to satisfy a third-party caveat.
- **Root key**: the server's root secret, used to verify the HMAC chain.
- **Binding**: link between a main macaroon and its discharge (to prevent reuse).

## Comparison with JWT and sessions

| Criterion           | Sessions          | JWT               | Macaroons              |
|---------------------|-------------------|-------------------|------------------------|
| Delegation          | No                | No                | Yes (native)           |
| Attenuation         | No                | No                | Yes (native)           |
| Revocation          | Immediate (store) | Difficult         | Via root key rotation  |
| Stateless           | No                | Yes               | Yes (HMAC verif.)      |
| Size                | Small (ID)        | Medium            | Grows with caveats     |
| Impl. complexity    | Low               | Low-medium        | High                   |

## In iam-pdp

```rust
use iam_pdp::tokens::macaroon::{
    MacaroonIssuer, Macaroon, Caveat, FirstPartyCaveat, ThirdPartyCaveat,
};

// Issue a root macaroon
let issuer = MacaroonIssuer::new(root_key);

let macaroon = issuer.create(MacaroonId {
    account: "user_123",
    permissions: vec!["read", "write"],
    resource: "storage:bucket:my-files",
})?;

// Attenuate: delegate read-only, valid until tomorrow
let attenuated = macaroon
    .add_first_party_caveat(FirstPartyCaveat::new("action in [read, list]"))
    .add_first_party_caveat(FirstPartyCaveat::new(
        format!("time < {}", (Utc::now() + Duration::days(1)).to_rfc3339())
    ));

// Serialize for transmission
let token_str = attenuated.serialize()?;

// Verification (server side)
let verifier = issuer.verifier();
verifier
    .satisfy_exact("action in [read, list]")
    .satisfy_general(|caveat| {
        // Verification of time caveats
        if let Some(time_str) = caveat.strip_prefix("time < ") {
            let deadline = DateTime::parse_from_rfc3339(time_str)?;
            Ok(Utc::now() < deadline)
        } else {
            Ok(false)
        }
    })
    .verify(&attenuated, root_key)?;

// iam-pdp integration
let credential = Credential::Macaroon(token_str);
let ctx = engine.authenticate(credential).await?;
```

## References

- [Macaroons: Cookies with Contextual Caveats (Google Research, 2014)](https://research.google/pubs/pub41892/)
- [libmacaroons — Reference implementation](https://github.com/rescrv/libmacaroons)
- [macaroon — Rust crate](https://crates.io/crates/macaroon)
- [Macaroons vs JWT — Detailed comparison](https://fly.io/blog/macaroons-escalated-privileges/)
