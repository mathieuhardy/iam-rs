# Asymmetric Encryption

## What is it?

**Asymmetric encryption** (or public-key cryptography) uses a **pair of mathematically linked keys**: a **public key** (which can be shared freely) and a **private key** (which is kept secret).

The public key can encrypt (or verify a signature), and only the matching private key can decrypt (or sign). This property solves the fundamental problem of key exchange: two parties can communicate securely without ever having exchanged a secret beforehand.

Invented in 1976 by Diffie and Hellman (concept) and in 1977 by Rivest, Shamir and Adleman (RSA), asymmetric cryptography is the foundation of the secure web, TLS, digital signatures and PKIs.

## How it works

### RSA

RSA relies on the difficulty of **factoring large integers**.

**Key generation:**
```
1. Choose two large primes p and q (2048+ bits each)
2. n = p × q        → public modulus
3. φ(n) = (p-1)(q-1)
4. Choose e: small integer coprime with φ(n) (often 65537)
5. d: modular inverse of e modulo φ(n) (d×e ≡ 1 mod φ(n))

Public key  : (n, e)
Private key : (n, d)  [knowing d is equivalent to factoring n]
```

**RSA-OAEP encryption:**
```
To encrypt m with the public key (n, e):
  c = m^e mod n  (simplification — OAEP adds random padding)
  
To decrypt c with the private key (n, d):
  m = c^d mod n
```

**RSA-PSS signature:**
```
To sign message m with the private key (n, d):
  hash = SHA256(m)
  sig  = hash^d mod n  (with random PSS padding)
  
To verify sig with the public key (n, e):
  hash' = sig^e mod n
  hash' == SHA256(m) ?
```

**Recommended RSA key sizes:**
- 2048 bits: minimum acceptable (≈112 bits of security)
- 3072 bits: recommended through 2030 (NIST)
- 4096 bits: high security, long-term

### ECC: Elliptic Curve Cryptography

ECC relies on the difficulty of the **elliptic curve discrete logarithm problem**. For equivalent security, ECC keys are much shorter than RSA keys.

```
Security comparison:
  RSA 2048 bits ≈ ECC 224 bits    (112 bits of security)
  RSA 3072 bits ≈ ECC 256 bits    (128 bits of security)
  RSA 7680 bits ≈ ECC 384 bits    (192 bits of security)
  RSA 15360 bits ≈ ECC 521 bits   (256 bits of security)

→ ECC 256 bits is much faster and more compact than RSA 3072 bits
   for the same security.
```

**Standardized curves:**

| Curve          | Alias          | Security | Usage                        |
|----------------|----------------|----------|------------------------------|
| secp256r1      | P-256, prime256v1 | 128 bits | TLS, ECDSA, ECDH (default) |
| secp384r1      | P-384          | 192 bits | High security, FIPS          |
| secp521r1      | P-521          | 260 bits | Very high security           |
| Curve25519     | X25519         | 128 bits | ECDH (key exchange)          |
| Ed25519        | Edwards25519   | 128 bits | Signatures (EdDSA)           |

**P-256 vs Curve25519/Ed25519**:
- P-256: NIST standard, FIPS-approved, universal support.
- Curve25519/Ed25519: designed by Daniel Bernstein, no suspicious "magic" constants, constant-time implementations are easier, preferred by the security community.

### ECDH: key exchange

```
Alice                              Bob
  │                                  │
  │  Generates private key a         │  Generates private key b
  │  Public key A = a × G            │  Public key B = b × G
  │  (G = generator point)           │
  │                                  │
  │  A ──────────────────────────── ►│
  │ ◄──────────────────────────────  │  B
  │                                  │
  │  Shared secret = a × B           │  Shared secret = b × A
  │                       = a×b×G    │                       = a×b×G
  │                       ✓ Identical
```

The shared secret is used to derive a symmetric key (via HKDF).

**X25519** (ECDH exchange on Curve25519) is used in TLS 1.3, Signal Protocol, Noise Protocol, WireGuard.

## What is it used for?

- **Digital signatures**: ECDSA (P-256), EdDSA (Ed25519) — see `docs/crypto/digital-signature.md`.
- **TLS key exchange**: ECDH/X25519 for forward secrecy in TLS 1.3.
- **Envelope encryption**: RSA-OAEP or ECDH-ES to encrypt a symmetric key.
- **JWT (JWS)**: RS256, ES256, EdDSA.
- **X.509 certificates**: RSA or ECDSA.
- **Post-quantum**: transition to ML-KEM/ML-DSA — see `docs/crypto/post-quantum.md`.

## Key terms

- **Public key**: can be shared freely. Used to encrypt or verify signatures.
- **Private key**: secret. Used to decrypt or sign.
- **OAEP**: Optimal Asymmetric Encryption Padding. Secure padding for RSA. Always use OAEP, never PKCS#1 v1.5.
- **PSS**: Probabilistic Signature Scheme. Secure padding for RSA signatures. Preferred over PKCS#1 v1.5 for signatures.
- **Forward Secrecy (PFS)**: property guaranteeing that if the long-term key is compromised, past sessions remain secure. Achieved via ephemeral ECDH.
- **ECDH**: Elliptic Curve Diffie-Hellman. Key exchange on an elliptic curve.
- **KEX**: Key Exchange. Key exchange protocol.

## In iam-pdp

```rust
use iam_pdp::crypto::asymmetric::{
    EcKeyPair, RsaKeyPair, Curve, EcdhKeyExchange,
};

// EC key generation (P-256)
let ec_keypair = EcKeyPair::generate(Curve::P256)?;
let public_key_bytes = ec_keypair.public_key_der()?;
let private_key_bytes = ec_keypair.private_key_pkcs8_der()?;

// Ed25519 key generation
let ed_keypair = EcKeyPair::generate(Curve::Ed25519)?;

// ECDH exchange (X25519)
let alice_keypair = EcKeyPair::generate(Curve::X25519)?;
let bob_public_key = /* ... */;

let shared_secret = EcdhKeyExchange::compute(
    &alice_keypair.private_key(),
    &bob_public_key,
)?;

// Derive a symmetric key from the shared secret
let aes_key = hkdf_derive(&shared_secret, b"iam-pdp-session-key", 32)?;

// RSA for compatibility with legacy systems
let rsa_keypair = RsaKeyPair::generate(2048)?;

// RSA-OAEP encryption (of a symmetric key, typically)
let encrypted_key = rsa_keypair.public_key()
    .encrypt_oaep(&aes_key, HashAlgorithm::Sha256)?;

// Decryption
let decrypted_key = rsa_keypair.private_key()
    .decrypt_oaep(&encrypted_key, HashAlgorithm::Sha256)?;
```

## References

- [RFC 8017 — PKCS#1 v2.2 (RSA-OAEP, RSA-PSS)](https://www.rfc-editor.org/rfc/rfc8017)
- [RFC 8032 — EdDSA (Ed25519, Ed448)](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 7748 — Elliptic Curves for ECDH (X25519, X448)](https://www.rfc-editor.org/rfc/rfc7748)
- [NIST SP 800-56A — Key Establishment Schemes](https://csrc.nist.gov/publications/detail/sp/800-56a/rev-3/final)
- [SafeCurves — Comparison of elliptic curves](https://safecurves.cr.yp.to/)
- [BSI — Algorithmic recommendations 2024](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html)
