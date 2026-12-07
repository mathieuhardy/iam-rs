# KDF: Key Derivation Functions

## What is it?

A **KDF** (Key Derivation Function) is a cryptographic function that derives one or more secret keys
from an input value (a password, a shared secret, a master key...). KDFs are designed for distinct
uses:

1. **Password KDFs** (PBKDF2, bcrypt, scrypt, Argon2): slow by design to resist brute-force attacks.
2. **Cryptographic key KDFs** (HKDF): fast, to derive several keys from a high-entropy shared
   secret.

The distinction is fundamental: **never** use HKDF to hash passwords (too fast), and **never** use
Argon2 to derive keys from an ECDH secret (needlessly slow, and passwords have little entropy
whereas shared secrets have 256 bits of entropy).

## How it works

### PBKDF2 (RFC 2898)

PBKDF2 applies a PRF (generally HMAC-SHA256) a large number of times:

```
DK = PRF(Password, Salt)^Iterations

More precisely:
  DK = T1 || T2 || ... || Tdklen/hlen
  Ti = F(Password, Salt, c, i)
  F = U1 XOR U2 XOR ... XOR Uc
  Ui = PRF(Password, U_{i-1})   (U0 = Salt || i)
```

```
OWASP 2024 parameters (PBKDF2-SHA512):
  iterations = 210 000
  salt       = 128 random bits
  output     = 256 bits
```

**Advantages**: simple, NIST/FIPS-approved, widely supported. **Disadvantages**: not memory-hard →
GPU and ASIC-friendly. Less secure than Argon2.

### bcrypt

Adaptation of Blowfish (1999). Salt embedded in the output.

```
$2b$12$saltsaltsaltsaltsalt..hashhashhashhashhash
  ─┬─ ─┬─ ─────────────────── ────────────────────
   │  cost    salt (22 chars)      hash (31 chars)
 version    2^cost iterations

Example: cost=12 → 2^12 = 4096 iterations
```

**Advantages**: very battle-tested, universal support. **Disadvantages**: limited to 72 bytes of
password, not memory-hard, no parallelism.

Recommended parameter in 2024: `cost >= 12` (prefer 13-14 for new applications).

### scrypt (RFC 7914)

scrypt adds a **memory** factor to the resistance, making GPUs/ASICs inefficient:

```
DK = scrypt(Passphrase, Salt, N, r, p, dkLen)

Parameters:
  N  = CPU/memory cost factor (memory work factor, power of 2)
  r  = block size (affects memory bandwidth)
  p  = parallelization factor
  
Required memory = 128 × N × r bytes

OWASP 2024 parameters:
  N = 2^17 (131072), r = 8, p = 1
  → Required memory: 128 × 131072 × 8 = 128 MB
```

### Argon2 (PHC 2015 winner — recommended)

Argon2 is the state of the art in 2024. Three variants:

```
Argon2i  : resists side-channel attacks, but vulnerable to
            time-memory trade-off attacks. For applications sensitive
            to side-channels (shared servers).

Argon2d  : resists GPU/ASIC, but vulnerable to side-channels.
            For cryptocurrencies, do NOT use for passwords.

Argon2id : RECOMMENDED. Hybrid: Argon2i phase then Argon2d.
           Resists both side-channels and GPU/ASIC.
```

PHC format: `$argon2id$v=19$m=19456,t=2,p=1$<salt_b64>$<hash_b64>`

```
OWASP 2024 parameters (Argon2id):
  m = 19 456    (19 MiB memory)
  t = 2         (2 iterations)
  p = 1         (1 thread)
  salt = 128 random bits
  output = 256 bits
  
Or for more security if memory is available:
  m = 65 536   (64 MiB)
  t = 3
  p = 4
```

### HKDF (RFC 5869): for cryptographic keys

HKDF derives keys from a high-entropy secret (ECDH output, TLS master secret, etc.). It is **fast**
because the input already has entropy.

```
HKDF(IKM, Salt, Info, L) = T(1) || T(2) || ... || T(ceil(L/HashLen))

Step 1 - Extract:
  PRK = HMAC-Hash(Salt, IKM)         ← pseudorandom key

Step 2 - Expand:
  T(1) = HMAC-Hash(PRK, Info || 0x01)
  T(2) = HMAC-Hash(PRK, T(1) || Info || 0x02)
  ...

Inputs:
  IKM  = Input Keying Material (e.g. ECDH shared_secret)
  Salt = random or fixed (optional)
  Info = context (e.g. "iam-pdp-session-key" to separate uses)
  L    = desired output length in bytes
```

**Typical usage: TLS 1.3** uses HKDF-SHA256 to derive all of its keys from the ECDH shared secret.

## Key terms

- **Memory-hard**: algorithm requiring a lot of RAM, reducing the efficiency of GPUs/ASICs.
- **Time-memory trade-off**: reducing time by increasing memory (and vice versa). Memory-hard KDFs
  resist it.
- **Cost factor**: parameter adjusting the computation time. To be adjusted regularly to keep pace
  with hardware power.
- **PRF**: Pseudorandom Function (e.g. HMAC-SHA256). Basic building block of KDFs.
- **IKM**: Input Keying Material. HKDF input.
- **PHC**: Password Hashing Competition. Competition that selected Argon2.
- **Pepper**: additional server-side secret added before hashing. If the DB leaks without the
  pepper, the hashes are unusable.

## Comparison

For passwords, all four are deliberately slow; what separates them is memory hardness and FIPS
status.

- **Argon2id** — memory-hard, not FIPS-approved. **The default choice.**
- **scrypt** — memory-hard, not FIPS-approved. Use it when no Argon2 implementation is available.
- **bcrypt** — low memory, not FIPS-approved. Legacy only.
- **PBKDF2** — low memory, FIPS-approved. Use it when FIPS compliance is required.

For deriving keys from existing key material there is only one answer:

- **HKDF** — no memory cost, fast, FIPS-approved. **The choice for cryptographic keys** (ECDH
  shared secrets and the like). It is not a password hash: it is not slow by design.

## In iam-pdp

```rust
use iam_pdp::crypto::kdf::{
    Argon2id, Argon2Params, Pbkdf2, HkdfSha256,
    PasswordHash, verify_password,
};

// --- Argon2id for passwords ---

let params = Argon2Params {
    memory_kib: 19_456,
    iterations: 2,
    parallelism: 1,
    output_length: 32,
};

let hasher = Argon2id::new(params);
let salt = iam_pdp::crypto::random_bytes(16);

let hash: PasswordHash = hasher.hash(password.as_bytes(), &salt)?;
// hash.to_string() → "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>"

// Verification (constant-time comparison)
let is_valid = hasher.verify(password.as_bytes(), &hash)?;

// --- HKDF for cryptographic keys ---

// Derive an AES key from an ECDH secret
let ecdh_shared_secret: [u8; 32] = /* ... */;
let hkdf = HkdfSha256::new(
    Some(b"iam-pdp-session-salt"),  // salt
    &ecdh_shared_secret,             // IKM
);

let mut aes_key = [0u8; 32];
let mut mac_key = [0u8; 32];

hkdf.expand(b"iam-pdp-aes-key", &mut aes_key)
    .expect("HKDF expand failed");
hkdf.expand(b"iam-pdp-mac-key", &mut mac_key)
    .expect("HKDF expand failed");

// --- PBKDF2 if FIPS is required ---
use iam_pdp::crypto::kdf::Pbkdf2Sha512;

let pbkdf2_hash = Pbkdf2Sha512::hash(
    password.as_bytes(),
    &salt,
    210_000,  // OWASP 2024 iterations
)?;
```

## References

- [RFC 9106 — Argon2](https://www.rfc-editor.org/rfc/rfc9106)
- [RFC 7914 — scrypt](https://www.rfc-editor.org/rfc/rfc7914)
- [RFC 2898 — PBKDF2](https://www.rfc-editor.org/rfc/rfc2898)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [OWASP — Password Storage Cheat
  Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Password Hashing Competition](https://www.password-hashing.net/)
- [NIST SP 800-132 — KDF for Storage
  Applications](https://csrc.nist.gov/publications/detail/sp/800-132/final)
