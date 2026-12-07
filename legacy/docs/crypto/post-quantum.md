# Post-Quantum Cryptography

## What is it?

**Post-quantum cryptography** (PQC) refers to cryptographic algorithms that resist attackers with a
large-scale **quantum computer**. Unlike classical cryptography, which relies on the computational
difficulty of problems such as factoring or the discrete logarithm, post-quantum algorithms rely on
different mathematical problems that quantum computers cannot solve efficiently.

The danger is concrete: **Shor's algorithm** (1994) allows a quantum computer to factor RSA and to
solve the discrete logarithm problem (ECC, ECDH, ECDSA) in polynomial time. A sufficiently powerful
quantum computer would completely break RSA-2048, ECDSA-256 and ECDH-X25519.

## The quantum threat: timeline

### Harvest Now, Decrypt Later

Even without an operational quantum computer today, the threat is real:

```
2024: An attacker (nation-state) collects and stores communications
      encrypted with RSA or ECDH.
       
2030-2035 (estimated): The attacker has a cryptographically relevant
                       quantum computer (CRQC).
                     
2035+: The attacker retroactively decrypts all the communications
       collected since 2024.
```

Data with a **confidentiality lifetime > 10 years** (state secrets, intellectual property, health)
must migrate to PQC now.

### CRQC estimate

```
IBM: first CRQC expected around 2030-2033
Google: similar timeline
NSA: PQC migration recommended for critical systems by 2030
ANSSI (France): recommends adopting hybrid approaches starting in 2024
```

## NIST PQC Standardization 2024

In 2024, NIST finalized the first set of PQC standards after a 7-year competition (2016-2024). Three
algorithms were standardized:

### ML-KEM (Module-Lattice Key Encapsulation Mechanism)

Formerly: CRYSTALS-Kyber. Standard: FIPS 203.

**Usage**: key exchange and asymmetric encryption. Replaces ECDH/RSA for key encapsulation.

```
Based on: Module Learning With Errors (MLWE)
Principle: it is hard to distinguish noisy vectors
           from a random matrix

Security levels:
  ML-KEM-512  : ~128 bits (Kyber512)  — fast
  ML-KEM-768  : ~192 bits (Kyber768)  — recommended
  ML-KEM-1024 : ~256 bits (Kyber1024) — high security

Sizes:
  ML-KEM-768 : public key 1184 B, ciphertext 1088 B
  vs ECDH-X25519 : public key 32 B, shared secret 32 B
  
  → PQC is much more verbose, with an impact on protocols
    (the TLS ClientHello can become very large)
```

### ML-DSA (Module-Lattice Digital Signature Algorithm)

Formerly: CRYSTALS-Dilithium. Standard: FIPS 204.

**Usage**: digital signatures. Replaces ECDSA/EdDSA/RSA-PSS.

```
Based on: Module Short Integer Solution (MSIS) and MLWE

Levels:
  ML-DSA-44 : ~128 bits (Dilithium2)
  ML-DSA-65 : ~192 bits (Dilithium3) — recommended
  ML-DSA-87 : ~256 bits (Dilithium5)

ML-DSA-65 sizes:
  Public key : 1952 bytes  (vs Ed25519: 32 bytes)
  Signature  : 3309 bytes  (vs Ed25519: 64 bytes)
  
  → Significant impact on JWT, X.509 certificates
```

### SLH-DSA (Stateless Hash-based Digital Signature Algorithm)

Formerly: SPHINCS+. Standard: FIPS 205.

**Usage**: alternative signatures based on hash functions.

```
Based on: security of hash functions (SHA-2, SHAKE)
          → No dependence on lattice problems

Advantage: relies on very well-understood primitives (hash)
Disadvantage: very large signatures (8 KB to 50 KB!)

Recommended usage: code signing, root certificates (rare issuance)
                   where size is not critical.
```

### FN-DSA (Falcon)

Formerly: Falcon. Standard: FIPS 206 (planned).

```
Based on: NTRU lattices
Advantage: very compact signatures compared to ML-DSA
  Falcon-512: 666-byte signature (vs ML-DSA-65: 3309 bytes)
Disadvantage: more complex implementation (floating-point arithmetic)
```

## Hybrid crypto: gradual transition

NIST and ANSSI recommend a **hybrid approach** during the transition:

```
Hybrid = Classical algorithm + PQC algorithm

Examples:
  ECDH-X25519 + ML-KEM-768  → two key exchanges
  Shared key = HKDF(ECDH_secret || MLKEM_secret)
  
  → If ML-KEM is broken (bug): X25519 is still classically secure
  → If X25519 is broken by a CRQC: ML-KEM protects

TLS 1.3 with hybrid PQC:
  X25519MLKEM768: IETF draft in progress
  → Supported in Chrome, Firefox, AWS, Cloudflare since 2024
```

## Impact on IAM protocols

### JWT and tokens

```
Problems:
  - ML-DSA-65 signature = 3309 bytes → JWT header+payload of 5+ KB
  - FN-DSA-512 signature = 666 bytes → more reasonable
  
Solutions:
  - Use reference token IDs rather than self-contained JWTs
  - Use CWT (CBOR) rather than JSON to reduce size
  - Accept larger tokens
```

### TLS 1.3

```
Problems:
  - ML-DSA certificates = very large
  - The TLS handshake may require several RTTs with PQC certs
  
Current solutions:
  - Use hybrid ECDSA + ML-DSA certs
  - Kyber/ML-KEM for key exchange (already deployed)
  - ECDSA certificates until browsers support ML-DSA
```

### X.509 certificates

```
An ML-DSA-65 certificate (signature) + RSA key:
  Estimated size: 5-10 KB (vs ~1-2 KB for ECDSA)
  
Complete certificate chain: 20-30 KB
→ Measurable but manageable network impact
```

## In iam-pdp

```rust
use iam_pdp::crypto::pqc::{
    MlKem768, MlDsa65, FnDsa512, HybridKex,
};
use iam_pdp::crypto::asymmetric::EcKeyPair;

// --- ML-KEM: PQC key exchange ---

// Generate an ML-KEM key pair
let (ml_kem_public, ml_kem_private) = MlKem768::generate()?;

// Encapsulate (sender side)
let (ciphertext, shared_secret) = MlKem768::encapsulate(&ml_kem_public)?;

// Decapsulate (recipient side)
let shared_secret = MlKem768::decapsulate(&ml_kem_private, &ciphertext)?;

// --- Hybrid ECDH + ML-KEM (recommended during the transition) ---

let hybrid_kex = HybridKex::new(
    EcKeyPair::generate(iam_pdp::crypto::Curve::X25519)?,
    MlKem768::generate()?,
);

// The shared key combines ECDH and ML-KEM via HKDF
let (combined_public, combined_private) = hybrid_kex.key_pair();
let (combined_ciphertext, hybrid_secret) = 
    HybridKex::encapsulate(&combined_public)?;
// hybrid_secret = HKDF(ecdh_secret || mlkem_secret)

// --- ML-DSA: PQC signatures ---

let (ml_dsa_pub, ml_dsa_priv) = MlDsa65::generate()?;
let signature = MlDsa65::sign(&ml_dsa_priv, message)?;
// signature.len() ≈ 3309 bytes
MlDsa65::verify(&ml_dsa_pub, message, &signature)?;

// --- iam-pdp configuration for PQC ---
let engine = IamEngine::builder()
    // Enable hybrid PQC for new tokens
    .token_signing_algorithm(SigningAlgorithm::HybridEd25519MlDsa65)
    // Hybrid key exchange for outbound connections
    .key_exchange(KeyExchange::HybridX25519MlKem768)
    .build()?;
```

## References

- [FIPS 203 — ML-KEM (Kyber)](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204 — ML-DSA (Dilithium)](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205 — SLH-DSA (SPHINCS+)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [ANSSI — PQC
  recommendations](https://www.ssi.gouv.fr/guide/migration-vers-la-cryptographie-post-quantique/)
- [Cloudflare — PQC deployment in
  production](https://blog.cloudflare.com/post-quantum-cryptography-goes-ga/)
- [IETF — TLS Key Share for Hybrid
  PQC](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/)
