# Cryptographic Hash Functions

## What is it?

A **cryptographic hash function** is a function that transforms an input of arbitrary size into a fixed-size output (the **digest** or **hash**), deterministically but in a practically irreversible way.

These functions are ubiquitous in security: data integrity, digital signatures, key derivation, password storage (via KDFs built on top of them), Merkle trees, etc.

## How it works

### Required properties

A cryptographic hash function must satisfy:

1. **Preimage resistance**: given `h`, it is infeasible to find `m` such that `H(m) = h`. (Irreversibility)
2. **Second preimage resistance**: given `m`, it is infeasible to find `m' ≠ m` such that `H(m) = H(m')`.
3. **Collision resistance**: it is infeasible to find two distinct messages `m` and `m'` such that `H(m) = H(m')`.

These properties have different strengths: collision resistance is the hardest to maintain (birthday paradox attack in `O(2^(n/2))`).

### SHA-2 (recommended family)

Standardized by NIST. Merkle-Damgård construction.

| Algorithm  | Digest size | Collision security | Performance (software)      |
|------------|-------------|--------------------|-----------------------------|
| SHA-256    | 256 bits    | 128 bits           | Good (SHA-NI on Intel)      |
| SHA-384    | 384 bits    | 192 bits           | Good (truncated SHA-512)    |
| SHA-512    | 512 bits    | 256 bits           | Very good on 64-bit         |
| SHA-512/256| 256 bits    | 256 bits (!) | More secure than SHA-256 against length extensions |

SHA-256 is the most common choice for signatures (JWT, TLS) and integrity.

### SHA-3 / Keccak

Winner of the NIST SHA-3 competition (2012). Based on the **sponge** construction, different from SHA-2. Designed to resist structural attacks that could affect SHA-2.

```
SHA3-256, SHA3-512 : fixed-size digests
SHAKE128, SHAKE256 : XOF (extendable output function), variable size
```

SHA-3 is slower than SHA-2 in software (without hardware acceleration), but its different design offers defense in depth.

### BLAKE3

Modern algorithm (2020) designed for maximum performance:
- **Parallelizable**: natively exploits SIMD and multithreading.
- **Very fast**: 2-6x faster than SHA-256 on a modern CPU.
- **Solid security**: based on ChaCha/BLAKE with a conservative design.
- **XOF**: can produce output of arbitrary size (like SHAKE).

```
BLAKE3 on a modern CPU with AVX-512:
  ~15 GB/s  vs  SHA-256 ~6 GB/s

Usage in iam-pdp:
  - Hashing of API keys (speed is critical)
  - Generation of nonces and identifiers
  - Fast integrity hashing
```

### MD5 and SHA-1: broken

**MD5** (1992): collisions found in 2004 by Wang and Yu. Completely broken for any cryptographic use. Never use it for integrity or signatures.

**SHA-1** (1995): first practical collision demonstrated in 2017 (SHAttered). Deprecated by NIST since 2011. Some uses are still present (Git, legacy TLS) but it should be avoided for any new system.

## What is it used for?

### Digital signatures

Signatures do not sign the raw message but its hash:
```
sign(message) = RSA(SHA256(message), private_key)
verify(sig, message) = RSA_verify(sig, SHA256(message), public_key)

→ Efficient even for large messages
→ The security of the signature depends on the collision resistance of the hash
```

### Data integrity

```
sha256sum file.iso > file.iso.sha256
# Distribute both files
sha256sum --check file.iso.sha256  # verify integrity
```

### Merkle Trees

Data structure that makes it possible to verify that an element belongs to a set without downloading the complete set.

```
         H(root)
        /        \
    H(AB)        H(CD)
   /     \      /     \
H(A)   H(B)  H(C)   H(D)

To verify that "A" is in the tree:
  Provide H(B), H(CD) → recompute up to the root
  → Proof of size O(log n)
```

Used in: Bitcoin, Certificate Transparency, Git.

### HMAC

HMAC uses a hash function to build an authenticated MAC:
```
HMAC(key, message) = H((key ⊕ opad) || H((key ⊕ ipad) || message))
```

Protects against **length extension attacks**, unlike H(key || message).

## Key terms

- **Digest**: output of the hash function (synonyms: hash, fingerprint).
- **Preimage**: input message whose hash is known.
- **Collision**: two distinct messages with the same hash.
- **Length extension attack**: attack on H(key || message) that allows extending the message without knowing the key. HMAC-SHA256 resists it, plain SHA-256 does not.
- **XOF (Extendable Output Function)**: version of a hash function producing variable-length output (SHAKE128, BLAKE3).
- **Merkle tree**: hash tree for efficient membership verification.

## In iam-pdp

```rust
use iam_pdp::crypto::hash::{Hasher, HashAlgorithm};

// SHA-256 for compatibility (JWT, X.509 certificates)
let digest = Hasher::sha256(data)?;

// SHA-512 for more security internally
let digest = Hasher::sha512(data)?;

// BLAKE3 for high-frequency operations (API keys)
let digest = Hasher::blake3(data);  // infallible, no Result

// Hashing API keys for DB storage
// (BLAKE3 because high entropy → no need for key stretching)
let api_key_hash = Hasher::blake3(raw_api_key.as_bytes());
db.store_api_key_hash(&api_key_hash).await?;

// Verifying the integrity of a policy file
let policy_digest = Hasher::sha256(&policy_bytes)?;
if policy_digest != expected_digest {
    return Err(IamError::PolicyIntegrityViolation);
}

// HMAC to authenticate symmetric tokens
use iam_pdp::crypto::mac::Hmac;
let mac = Hmac::sha256(&secret_key, &message)?;
let is_valid = Hmac::sha256_verify(&secret_key, &message, &mac)?;
```

## References

- [FIPS 180-4 — SHA-2 Standard](https://csrc.nist.gov/publications/detail/fips/180/4/final)
- [FIPS 202 — SHA-3 Standard](https://csrc.nist.gov/publications/detail/fips/202/final)
- [BLAKE3 — Cryptographic Hashing](https://github.com/BLAKE3-team/BLAKE3)
- [SHAttered — SHA-1 Collision (2017)](https://shattered.io/)
- [RFC 2104 — HMAC](https://www.rfc-editor.org/rfc/rfc2104)
- [Cryptographic Hash Functions — Dan Boneh's crypto course](https://crypto.stanford.edu/~dabo/courses/OnlineCrypto/)
