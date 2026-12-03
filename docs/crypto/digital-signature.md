# Digital Signatures

## What is it?

A **digital signature** is an asymmetric cryptographic mechanism that allows an entity to prove the authenticity and integrity of a message, and to ensure **non-repudiation**: the signer cannot deny having signed (only their private key can produce a valid signature under their public key).

Unlike MACs (symmetric), digital signatures allow **anyone** with the public key to verify the signature, without needing the signing secret. This is what makes X.509 certificates possible: your browser verifies a CA's signature without ever having had prior contact with it.

## How it works

### RSA-PSS (RFC 8017)

RSA-PSS (Probabilistic Signature Scheme) is the modern, secure version of RSA signatures. The older PKCS#1 v1.5 scheme is still common (RS256 in JWT) but RSA-PSS (PS256) is preferred for new systems.

```
Signing with private key (n, d):
  1. hash = SHA256(message)
  2. em   = PSS_encode(hash, salt)   ← random salt
  3. sig  = em^d mod n               ← modular exponentiation

Verification with public key (n, e):
  1. em'  = sig^e mod n
  2. hash' = PSS_decode(em')
  3. Check hash' == SHA256(message)

Advantage of PSS (vs PKCS#1 v1.5):
  - Random salt: two signatures of the same message differ
  - Security proof in the random oracle model
  - Resistant to known structural attacks
```

**Recommended parameters**: RSA-2048 minimum, SHA-256 or SHA-384. PSS salt length = hash length.

### ECDSA (Elliptic Curve Digital Signature Algorithm)

ECDSA operates on elliptic curves. For the same security, keys are 10x shorter than RSA.

```
Signing with private key d, curve P-256:
  1. hash = SHA256(message)
  2. k = random_in_[1, n-1]    ← k must be UNIQUE and RANDOM
  3. R = k × G                  ← scalar multiplication
  4. r = R.x mod n
  5. s = k^-1 × (hash + r × d) mod n
  sig = (r, s)

Verification with public key Q = d × G:
  1. hash = SHA256(message)
  2. w = s^-1 mod n
  3. u1 = hash × w mod n
  4. u2 = r × w mod n
  5. X = u1 × G + u2 × Q
  6. Check X.x mod n == r
```

**Critical DANGER**: if `k` is reused for two different signatures, the private key is recoverable! Sony's PS3 was hacked in 2010 precisely because of a fixed k in their ECDSA implementation.

**Solution**: use deterministic k generation (RFC 6979) — derives k from the private key and the message, removing the dependence on randomness.

### Ed25519 (Edwards-curve Digital Signature Algorithm)

Ed25519 was designed by Daniel Bernstein on the Edwards Curve25519 curve. It is the **recommended** signature algorithm for new systems.

```
Signing with private key (64 bytes = seed || public key):
  1. (nonce_hash, A) = expand(private_key_seed)
  2. r = H(nonce_hash || message)   ← deterministic!
  3. R = r × B                      ← B = generator point of the curve
  4. S = (r + H(R || A || message) × a) mod l
  sig = (R, S)   = 64 bytes

Verification with public key A:
  Check: S × B == R + H(R || A || message) × A
```

**Advantages of Ed25519**:
- **Deterministic**: no random k → no vulnerability if the RNG is weak.
- **Fast**: signing in ~40µs, verification in ~100µs on a modern CPU.
- **Compact**: 64-byte signature, 32-byte public key.
- **Robust**: no timing attacks by construction (constant-time arithmetic).
- **Simple to implement correctly**: far fewer pitfalls than RSA or ECDSA.

## What is it used for?

- **JWT (JWS)**: RS256 (RSA-PKCS1v5-SHA256), PS256 (RSA-PSS), ES256 (ECDSA-P256), EdDSA (Ed25519).
- **X.509 certificates**: signature by the CA with RSA-SHA256 or ECDSA-SHA256.
- **Code signing**: proving that a binary has not been tampered with (Authenticode, GPG).
- **Git commits and tags**: GPG signing of commits.
- **Legal documents**: eIDAS qualified signatures in Europe.
- **TLS**: the server's signature in the TLS handshake (CertificateVerify).

## Key terms

- **Non-repudiation**: the signer cannot deny having signed (only their private key can sign).
- **Deterministic signature**: signature that does not depend on randomness (Ed25519, RFC 6979 ECDSA).
- **Nonce k**: random value used in ECDSA. Must be unique per signature, otherwise the private key is compromised.
- **PSS**: Probabilistic Signature Scheme. RSA padding with a random salt.
- **EdDSA**: Edwards-curve Digital Signature Algorithm. Family including Ed25519 and Ed448.
- **FIPS 186**: NIST standard defining DSA, ECDSA and EdDSA.

## Choosing the algorithm

| Algorithm   | Key    | Signature  | Speed    | Recommendation         |
|-------------|--------|------------|----------|------------------------|
| Ed25519     | 32 B   | 64 B       | ⭐⭐⭐    | Best general choice     |
| ES256       | 65 B   | 64 B       | ⭐⭐⭐    | OIDC standard, FIPS OK  |
| ES384       | 97 B   | 96 B       | ⭐⭐      | High security FIPS      |
| PS256       | >256 B | 256 B      | ⭐⭐      | Modern RSA, FIPS        |
| RS256       | >256 B | 256 B      | ⭐        | Legacy interop          |

## In iam-pdp

```rust
use iam_pdp::crypto::signature::{
    Ed25519Signer, EcdsaSigner, RsaSigner, Verifier,
    SigningAlgorithm, Curve,
};

// Ed25519 (recommended)
let signer = Ed25519Signer::generate()?;
let signature = signer.sign(message)?;

// Verification
let verifier = Ed25519Verifier::from_public_key(signer.public_key());
verifier.verify(message, &signature)?;  // Err if invalid

// ECDSA P-256 (ES256 in JWT)
let ecdsa_key = EcdsaSigner::generate(Curve::P256)?;
let sig = ecdsa_key.sign(message)?;

// RSA-PSS (PS256, for FIPS/enterprise compatibility)
let rsa_key = RsaSigner::generate(2048)?;
let sig = rsa_key.sign_pss(message, HashAlgorithm::Sha256)?;

// JWT signing (iam-pdp uses these primitives for JWTs)
let jwt_issuer = iam_pdp::tokens::jwt::JwtIssuer::builder()
    .algorithm(SigningAlgorithm::EdDsa)   // Ed25519 for new JWTs
    .private_key_pem(ed25519_pem)
    .build()?;

// Verifying a signature from a raw public key
// (e.g. verifying an external token)
let raw_public_key: [u8; 32] = /* ... */;
let verifier = Ed25519Verifier::from_raw_bytes(&raw_public_key)?;
verifier.verify(message, &signature)?;
```

## References

- [RFC 8032 — EdDSA: Edwards-Curve Digital Signature Algorithm](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 6979 — Deterministic ECDSA](https://www.rfc-editor.org/rfc/rfc6979)
- [RFC 8017 — PKCS#1 v2.2 (RSA-PSS)](https://www.rfc-editor.org/rfc/rfc8017)
- [NIST FIPS 186-5 — Digital Signature Standard](https://csrc.nist.gov/publications/detail/fips/186/5/final)
- [SafeCurves — Why Ed25519](https://safecurves.cr.yp.to/)
- [Sony PS3 ECDSA Fail (reused k)](https://www.bbc.co.uk/news/technology-12116051)
