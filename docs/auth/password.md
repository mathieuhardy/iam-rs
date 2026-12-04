# Password authentication

## What is it?

The password is the most widespread authentication method: a secret memorized by the user, presented
at each login. Despite its many limitations, it remains the first factor in nearly all systems.

The main challenge is not verifying the password, but **storing it securely**. If the database is
compromised, passwords must not be recoverable by the attacker.

## How it works

### Secure storage: hash + salt

Never store a password in plaintext, nor encrypted (encryption is reversible). The solution is the
**cryptographic hash with salt**:

```
Registration:
  password = "hunter2"
  salt = random_bytes(16)          → unique salt per user
  hash = password_hash(password, salt, params)
  store(username, salt, hash, params)

Verification:
  candidate = "hunter2"            → entered by the user
  (salt, hash, params) = load(username)
  candidate_hash = password_hash(candidate, salt, params)
  match = constant_time_eq(candidate_hash, hash)
```

The **salt** ensures that two users with the same password have different hashes, making rainbow
tables unusable.

The comparison must be **constant-time** (`constant_time_eq`) to avoid timing attacks.

### Recommended algorithms

#### bcrypt

Invented in 1999 by Niels Provos and David Mazières. Includes the salt in its output, adaptive via
the `cost` parameter.

```
$2b$12$saltsaltsaltsaltsalt..hashhashhashhashhash
 ─┬─ ─┬─ ─────────────────── ────────────────────
  │   │      salt (22 chars)    hash (31 chars)
  │  cost (2^12 = 4096 iterations)
 version
```

**Limitation**: fixed memory (4 KB), vulnerable to GPU attacks if the cost is insufficient. Do not
go below `cost=12` in 2024.

#### PBKDF2 (RFC 2898)

Applies a pseudo-random function (typically HMAC-SHA256) a large number of iterations. Not
memory-hard, but simple and FIPS-approved.

```
DK = PBKDF2(PRF, Password, Salt, Iterations, dkLen)
```

OWASP 2024 parameters: `PBKDF2-SHA512, 210000 iterations, 128-bit salt`.

#### Argon2 (PHC 2015 winner — recommended)

Argon2 is the winner of the **Password Hashing Competition** (2015). It is memory-hard, which
resists GPU/ASIC attacks. It is the **recommended** algorithm for any new system.

**Three variants:**

| Variant   | Resistance          | Recommended use                         |
|-----------|---------------------|-----------------------------------------|
| Argon2d   | Side-channel attack | Cryptocurrencies (not for passwords)    |
| Argon2i   | GPU/ASIC            | Passwords if side-channel is a risk     |
| Argon2id  | GPU/ASIC + side-ch  | Passwords (recommended by default)      |

**Recommended Argon2id parameters (OWASP 2024):**
- `m = 19 456` (19 MiB of memory)
- `t = 2` (2 iterations)
- `p = 1` (1 thread)
- salt: 128 random bits
- hash output: 256 bits

PHC storage format: `$argon2id$v=19$m=19456,t=2,p=1$<salt_b64>$<hash_b64>`

## What is it used for?

The password is the first authentication factor in most flows:
- Login to a web or mobile application
- Unlocking a password manager
- First factor before MFA (TOTP, FIDO2)

## Key terms

- **Salt**: random value unique per user, stored with the hash. Makes rainbow tables useless.
- **Work factor / cost**: parameter controlling the computation time. The higher it is, the slower
  it is for everyone (including attackers).
- **Memory-hard**: algorithm requiring a lot of RAM, resistant to GPUs and ASICs that have many
  cores but little RAM per core.
- **Pepper**: additional server-side secret (not stored in the DB), added before the hash. If the DB
  is compromised but not the code/config, the hashes are unusable.
- **Timing attack**: attack exploiting a non-constant-time hash comparison.
- **Rainbow table**: precomputed hash → password table. Made useless by salts.

## Password policy (NIST 800-63B)

NIST recommendations have evolved and are often counter-intuitive:

**What NIST recommends:**
- Minimum length of 8 characters (15 recommended)
- Maximum length of at least 64 characters
- No mandatory complexity rules (uppercase/digit/symbol): they hurt memorability without improving
  security
- Check against lists of compromised passwords (Have I Been Pwned)
- No periodic forced rotation (except in case of confirmed compromise)
- No password hints

**What NIST advises against:**
- "Must contain an uppercase letter, a digit and a symbol" rules
- Mandatory rotation every 90 days
- Security questions as a recovery factor

### Have I Been Pwned (HIBP)

HIBP is an API for checking whether a password appears in compromised databases. The API uses a
**k-anonymity** protocol so as not to expose the password:

```
1. hash = SHA1(password)              → "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
2. prefix = hash[0..5]               → "5BAA6"
3. GET https://api.pwnedpasswords.com/range/5BAA6
4. Response: list of suffixes + count
   1E4C9B93F3F0682250B6CF8331B7EE68FD8:3730471   ← our hash!
5. If suffix matches and count > 0: password compromised
```

Only the first 5 characters of the SHA1 hash are sent. The API returns ~500 matching hashes, and the
comparison is done locally.

## Limitations of passwords alone

- **Phishing**: the user can be tricked into entering their password on a fake site.
- **Credential stuffing**: reuse of login/password pairs from leaks.
- **Brute force**: dictionary or brute-force attack.
- **Keyloggers**: interception of the password as it is typed.
- **Reuse**: most users reuse their passwords.

This is why passwords must be combined with a second factor (TOTP, FIDO2) to reach AAL2.

## In iam-pdp

```rust
use iam_pdp::auth::password::{PasswordHasher, PasswordPolicy, HibpChecker};
use iam_pdp::Credential;

// --- Hasher configuration ---
let hasher = PasswordHasher::argon2id(Argon2Params {
    memory_kib: 19_456,
    iterations: 2,
    parallelism: 1,
});

// --- Registration ---
// HIBP check before accepting the password
let hibp = HibpChecker::new(); // HTTP client injected
if hibp.is_pwned(&password).await? {
    return Err(IamError::PasswordCompromised);
}

// Policy check
let policy = PasswordPolicy {
    min_length: 12,
    max_length: 128,
    check_hibp: true,
};
policy.validate(&password)?;

// Hashing and storage
let hash = hasher.hash(&password)?;
user_store.set_password_hash(user_id, &hash).await?;

// --- Authentication ---
let credential = Credential::Password {
    username: "alice".to_string(),
    password: "my_secret_password".to_string(),
};

let ctx = engine.authenticate(credential).await?;
// ctx.assurance_level() == AssuranceLevel::Aal1

// --- Manual verification ---
let stored_hash = user_store.get_password_hash(user_id).await?;
if hasher.verify(&password, &stored_hash)? {
    // authenticated
}
```

## References

- [RFC 9106 — Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106)
- [RFC 2898 — PBKDF2](https://www.rfc-editor.org/rfc/rfc2898)
- [NIST SP 800-63B — Digital Identity Guidelines:
  Authentication](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [OWASP — Password Storage Cheat
  Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Have I Been Pwned — API](https://haveibeenpwned.com/API/v3)
- [Password Hashing Competition](https://www.password-hashing.net/)
