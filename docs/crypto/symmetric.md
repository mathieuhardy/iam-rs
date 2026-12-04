# Symmetric Encryption

## What is it?

**Symmetric encryption** uses the **same key** to encrypt and decrypt data. This is fundamentally
different from asymmetric encryption (RSA, ECC), where a public key encrypts and a private key
decrypts.

Symmetric encryption is much faster than asymmetric (100x to 1000x) and is used to encrypt the bulk
of data: TLS communications, data at rest, files. Asymmetric is only used for key exchange and
signatures.

**AES** (Advanced Encryption Standard) has been the dominant symmetric algorithm since 2001,
standardized by NIST after an international competition.

## How it works

### AES: basic structure

AES operates on **128-bit blocks** with keys of **128, 192 or 256 bits**. It is a
substitution-permutation network cipher with rounds (10, 12 or 14 depending on the key size).

AES alone (ECB mode) is not enough: a **mode of operation** is needed to encrypt data of arbitrary
size and to provide additional security properties.

### Modes of operation

**ECB (Electronic Codebook)** — never use:

```
ECB encrypts each block independently.
Two identical blocks → same ciphertext.
→ Reveals patterns in the data.

Famous example: the Linux penguin image encrypted in ECB:
the shapes remain visible because identical blocks
produce the same encrypted blocks.
```

**CBC (Cipher Block Chaining)** — legacy:

```
Each block is XORed with the previous block before encryption.
→ No patterns revealed.

Problems:
  - No authentication: the ciphertext can be modified
  - Vulnerable to padding oracle if poorly implemented
  - Not parallelizable for encryption
  - IV must be random and unique
```

**CTR (Counter Mode)** — turns AES into a stream cipher:

```
AES(key, nonce || counter) XOR plaintext

→ Parallelizable
→ No padding required
→ Still no authentication: a MAC must be added
```

**GCM (Galois/Counter Mode)** — recommended AEAD:

```
AES-GCM = CTR + Galois authentication

Inputs:
  key   = 128 or 256 bits
  nonce = 96 bits (12 bytes) UNIQUE per (key, message)
  AAD   = associated data that is authenticated but not encrypted
  
Output:
  ciphertext = same length as the plaintext
  tag        = 128 bits (authentication)

Properties:
  ✓ Confidentiality (CTR encryption)
  ✓ Integrity (GHASH tag)
  ✓ Authentication of AAD (headers, metadata)
  ✓ Parallelizable
  ✓ Excellent performance with AES-NI

DANGER: if the same nonce is reused with the same key,
the attacker can recover the key and forge messages.
```

### ChaCha20-Poly1305

Alternative to AES-GCM, developed by Daniel Bernstein:

```
ChaCha20 : stream cipher based on an ARX (Add-Rotate-XOR) design
Poly1305  : universal MAC

Advantages vs AES-GCM:
  - Better performance on CPUs WITHOUT AES-NI (low-end ARM mobiles)
  - Resistant to timing attacks by construction (no table lookups)
  - 96-bit nonce like AES-GCM

Disadvantages:
  - Less performant if AES-NI is available
  - Not FIPS-approved (an issue for some US sectors)
```

**TLS 1.3** supports both: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
`TLS_CHACHA20_POLY1305_SHA256`.

### AEAD: Authenticated Encryption with Associated Data

AEAD is the security property targeted by AES-GCM and ChaCha20-Poly1305:

```
Encrypt-then-MAC (safe construction):
  ciphertext = Encrypt(key, nonce, plaintext)
  tag = MAC(mac_key, ciphertext || aad || nonce_length || aad_length)
  
  Verification: compute the MAC over the ciphertext, compare in constant time.
  If valid, decrypt.
  
  → Avoids decryption oracle attacks
  → Authenticates both the content and the metadata (AAD)
```

## What is it used for?

- **TLS**: AES-GCM encrypts application data in TLS 1.2 and 1.3.
- **File encryption**: AES-256-GCM for secrets at rest.
- **Encrypted cookies**: ChaCha20-Poly1305 for client-side sessions.
- **PASETO v4.local local tokens**: XChaCha20-Poly1305 (192-bit nonce).

## Key terms

- **Block cipher**: cipher operating on fixed-size blocks (AES: 128 bits).
- **Mode of operation**: way of chaining block cipher operations for arbitrary data.
- **AEAD**: Authenticated Encryption with Associated Data. Guarantees confidentiality + integrity.
- **Nonce**: Number used Once. Unique value per encryption operation. Never reuse with the same key.
- **IV (Initialization Vector)**: synonym for nonce in CBC modes.
- **Tag**: MAC value produced by GCM/Poly1305. Verified before decryption.
- **AAD**: Additional Associated Data. Data that is authenticated but not encrypted (headers,
  metadata).
- **AES-NI**: Intel/AMD hardware instructions to accelerate AES.

## In iam-pdp

```rust
use iam_pdp::crypto::symmetric::{AesGcm, ChaCha20Poly1305, Aead};

// AES-256-GCM to encrypt sensitive data
let aes_gcm = AesGcm::new_256(&key)?;

// Generate a unique nonce (NEVER reuse)
let nonce = AesGcm::generate_nonce(); // 12 random bytes

// Encrypt with authenticated data (AAD)
let ciphertext_and_tag = aes_gcm.encrypt(
    &nonce,
    plaintext,
    // AAD: data that is authenticated but not encrypted
    // E.g. record ID to bind the ciphertext to its context
    record_id.as_bytes(),
)?;

// Decrypt (verifies the tag before decrypting)
let plaintext = aes_gcm.decrypt(
    &nonce,
    &ciphertext_and_tag,
    record_id.as_bytes(),
)?; // Error if tag is invalid (tampered data)

// ChaCha20-Poly1305 for environments without AES-NI
let chacha = ChaCha20Poly1305::new(&key)?;
let nonce = ChaCha20Poly1305::generate_nonce(); // 12 bytes
let ct = chacha.encrypt(&nonce, plaintext, aad)?;

// iam-pdp uses AEAD to encrypt sensitive
// data at rest (session tokens, API key secrets, etc.)
engine.crypto().encrypt_at_rest(sensitive_data).await?
// → uses AES-256-GCM with key rotation via KMS
```

## References

- [NIST FIPS 197 — AES Standard](https://csrc.nist.gov/publications/detail/fips/197/final)
- [NIST SP 800-38D — GCM Mode](https://csrc.nist.gov/publications/detail/sp/800-38d/final)
- [RFC 8439 — ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439)
- [AES-GCM Nonce Reuse Attacks](https://fernet.io/notes/aes-gcm-nonce-reuse.html)
- [Cryptopals — AES Exercises](https://cryptopals.com/sets/2)
