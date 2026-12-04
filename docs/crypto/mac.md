# MAC: Message Authentication Code

## What is it?

A **MAC** (Message Authentication Code) is a value computed from a message and a **symmetric secret
key**, making it possible to verify both the **integrity** and the **authenticity** of the message.
Unlike hash functions alone, a MAC guarantees that only someone who holds the key could have
produced the value.

The fundamental difference with an asymmetric digital signature: the MAC uses a **symmetric** key
(shared between sender and receiver), whereas a signature uses a private key (which only the signer
holds). The MAC provides authenticity between parties that share the same secret, but not
non-repudiation (both parties can produce the same MAC).

## How it works

### HMAC (Hash-based MAC, RFC 2104)

HMAC builds a secure MAC from a cryptographic hash function:

```
HMAC(K, m) = H((K ⊕ opad) || H((K ⊕ ipad) || m))

Where:
  H    = hash function (SHA-256, SHA-512, BLAKE2...)
  K    = key (padded to the block size of H)
  ipad = 0x36 repeated (inner padding)
  opad = 0x5C repeated (outer padding)
  ||   = concatenation
  ⊕    = XOR
```

**Why this complex construction and not just H(K || m)?**

The naive construction `H(K || m)` is vulnerable to **length extension attacks** (SHA-1 and SHA-2 in
Merkle-Damgård construction): an attacker who knows `H(K || m)` can compute `H(K || m || extension)`
without knowing K.

HMAC solves this: even if H has structural weaknesses, HMAC remains secure.

```
HMAC-SHA256 on a 1 KB message:
  - Speed   : ~1 GB/s on a modern CPU
  - Output  : 256 bits (32 bytes)
  - Security: 128 bits (brute-force attack on K)
```

### Poly1305

Ultra-high-performance MAC designed by Daniel Bernstein, used with ChaCha20 (ChaCha20-Poly1305 AEAD)
and in TLS 1.3.

```
Construction:
  - Based on arithmetic in GF(2^130 - 5)
  - One ephemeral 32-byte key per message
  - Output: 128 bits (16 bytes)
  - Speed: ~6 GB/s on AVX2 (faster than HMAC)
```

**Important**: Poly1305 is a "one-time" MAC — the key must be **unique per message**. In
ChaCha20-Poly1305, the Poly1305 key is derived from the encryption key and the nonce, which
guarantees uniqueness.

### CMAC (Cipher-based MAC, NIST SP 800-38B)

CMAC builds a MAC from a block cipher (AES):

```
CMAC_AES(K, m) = AES_CBC_Last_Block(K, m)
                 (with padding and subkey derivation)

Advantages:
  - FIPS-approved (useful for US compliance environments)
  - Based on AES (accelerated by AES-NI)
  
Disadvantages vs HMAC:
  - More complex to implement correctly
  - Less support in libraries
```

### GHASH (used in AES-GCM)

GHASH is the authentication component of AES-GCM:

```
GHASH(H, A, C) = polynomial operation in GF(2^128)
H = AES(key, 0^128)   ← H is derived from the key

Weakness: if the nonce is reused with the same key,
the attacker can recover H and forge messages.
→ NEVER reuse a nonce with AES-GCM.
```

## What is it used for?

- **HMAC-SHA256**: protection of API tokens and signed cookies (often called "signed cookies").
- **HMAC in JWT (HS256)**: JWT token signatures when the server shares a secret with itself.
- **HMAC for webhooks**: GitHub and Stripe sign their webhook payloads with HMAC-SHA256 so that the
  recipient can verify authenticity.
- **Poly1305**: MAC component of ChaCha20-Poly1305 (TLS 1.3, PASETO).
- **CMAC**: FIPS environments.

**Webhook verification:**
```
GitHub sends:
  X-Hub-Signature-256: sha256=<HMAC-SHA256(webhook_secret, body)>

Verification:
  expected = HMAC-SHA256(webhook_secret, raw_body)
  received = header["X-Hub-Signature-256"].strip_prefix("sha256=")
  constant_time_eq(expected, received)   ← constant time is MANDATORY
```

## Key terms

- **MAC**: authentication value computed with a symmetric key.
- **HMAC**: Hash-based MAC. Built on a hash function.
- **Poly1305**: MAC based on polynomial arithmetic. Used with ChaCha20.
- **CMAC**: Cipher-based MAC. Based on AES.
- **Length extension attack**: attack on H(K || m), blocked by HMAC.
- **One-time MAC**: MAC whose key must be used only once (Poly1305).
- **Timing attack**: attack exploiting non-constant-time comparison. MAC verification must always be
  constant-time.
- **Non-repudiation**: property that only the signer can produce the signature. Symmetric MACs do
  not provide it (both parties share the key).

## MAC vs digital signature

| Criterion             | MAC (HMAC, Poly1305)      | Digital signature (ECDSA, Ed25519)   |
|-----------------------|---------------------------|--------------------------------------|
| Key                   | Symmetric (shared)        | Asymmetric (private/public)          |
| Verification          | Any party with the key    | Any party with the public key        |
| Non-repudiation       | No                        | Yes                                  |
| Speed                 | Very fast                 | Fast (ECC) / Slow (RSA)              |
| Use case              | Integrity between parties | Publicly verifiable signatures       |
| JWT                   | HS256 (shared secret)     | RS256, ES256, EdDSA                  |

## In iam-pdp

```rust
use iam_pdp::crypto::mac::{Hmac, HashAlgorithm};

// HMAC-SHA256 to sign internal tokens or cookies
let mac_key: [u8; 32] = /* derived secret key */;

let message = b"user_id=123&exp=1700000000";
let mac = Hmac::compute(HashAlgorithm::Sha256, &mac_key, message)?;

// Constant-time verification (mandatory!)
let is_valid = Hmac::verify(HashAlgorithm::Sha256, &mac_key, message, &mac)?;

// Signed cookie
let cookie_value = format!("{}|{}", payload_b64, hex::encode(&mac));

// Webhook verification (GitHub style)
async fn verify_github_webhook(
    secret: &[u8],
    signature_header: &str,
    body: &[u8],
) -> bool {
    let expected = Hmac::compute(HashAlgorithm::Sha256, secret, body)
        .expect("HMAC computation failed");
    
    let received = hex::decode(
        signature_header.strip_prefix("sha256=").unwrap_or("")
    ).unwrap_or_default();
    
    // Constant-time comparison (do NOT use ==)
    iam_pdp::crypto::constant_time_eq(&expected, &received)
}

// HMAC for TOTP/HOTP (see docs/auth/otp-hotp-totp.md)
// HOTP(K, C) = Truncate(HMAC-SHA1(K, C))
let hotp_mac = Hmac::compute(HashAlgorithm::Sha1, &secret, &counter_bytes)?;
```

## References

- [RFC 2104 — HMAC: Keyed-Hashing for Message
  Authentication](https://www.rfc-editor.org/rfc/rfc2104)
- [NIST SP 800-38B — CMAC Mode](https://csrc.nist.gov/publications/detail/sp/800-38b/final)
- [RFC 8439 — Poly1305 (in ChaCha20-Poly1305)](https://www.rfc-editor.org/rfc/rfc8439)
- [The Poly1305-AES Message Authentication Code —
  Bernstein](https://cr.yp.to/mac/poly1305-20050329.pdf)
- [OWASP — Cryptographic Storage Cheat Sheet (MAC
  section)](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
