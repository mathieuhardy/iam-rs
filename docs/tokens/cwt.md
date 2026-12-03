# CWT: CBOR Web Token

## What is it?

**CWT** (CBOR Web Token, RFC 8392) is the binary equivalent of JWT, designed for resource-constrained environments: IoT, embedded systems, BLE/NFC devices, low-bandwidth networks.

It is based on **CBOR** (Concise Binary Object Representation, RFC 7049/8949), a binary serialization format inspired by JSON but much more compact. A CBOR message is typically 2 to 4 times smaller than its JSON equivalent.

The COSE family (CBOR Object Signing and Encryption, RFC 8152/9052) is the equivalent of JOSE for CBOR:
- **COSE_Sign1**: single signature (equivalent to compact JWS)
- **COSE_Sign**: multiple signatures
- **COSE_Encrypt0**: encryption with a symmetric key (equivalent to compact JWE)
- **COSE_Mac0**: MAC with a symmetric key

## How it works

### CBOR: compact binary format

CBOR encodes common types very compactly:

```
JSON  : {"sub":"user123","exp":1700000000,"iat":1699996400}
Size  : 56 bytes

CBOR  : A3 01 67 75 73 65 72 31 32 33 04 1A 65 5C C0 00 06 1A 65 5C B4 10
Size  : 22 bytes  → 60% more compact

With the CWT numeric claim keys:
  "sub" → 2 (one byte instead of 5)
  "exp" → 4
  "iat" → 6
```

### Structure of a CWT (COSE_Sign1)

```
CWT = COSE_Sign1(
    protected_header: { alg: ES256 },     ← CBOR
    unprotected_header: {},
    payload: {                             ← CWT claims (CBOR)
        2: "user123",   ← sub
        4: 1700000000,  ← exp
        6: 1699996400,  ← iat
        1: "issuer",    ← iss
    },
    signature: bytes                       ← ECDSA/EdDSA
)
```

### CWT claims (RFC 8392)

Claims use **integer numbers** to save space:

| Number | Name  | Type       | Description          |
|--------|-------|------------|----------------------|
| 1      | `iss` | text       | Issuer               |
| 2      | `sub` | text       | Subject              |
| 3      | `aud` | text/array | Audience             |
| 4      | `exp` | uint       | Expiration (epoch)   |
| 5      | `nbf` | uint       | Not Before           |
| 6      | `iat` | uint       | Issued At            |
| 7      | `cti` | bytes      | CWT ID (≈ jti)       |

### COSE algorithms

| COSE number | Algorithm   | Usage           |
|-------------|-------------|-----------------|
| -7          | ES256       | ECDSA P-256 (default)|
| -35         | ES384       | ECDSA P-384     |
| -8          | EdDSA       | Ed25519         |
| -47         | ES256K      | ECDSA secp256k1 |
| 5           | HMAC256/64  | Truncated MAC   |
| 15          | AES-CCM-16  | IoT encryption  |

## What is it used for?

- **IoT and embedded**: ARM Cortex-M microcontrollers with a few KB of RAM. JSON is too verbose.
- **BLE and NFC**: protocols with a very limited MTU (NFC: ~250 bytes max).
- **LoRaWAN**: very limited payload (a few tens of bytes).
- **COSE for firmware updates**: SUIT (Software Updates for Internet of Things) uses COSE to sign update manifests.
- **Remote attestation** (EAT — Entity Attestation Token, RFC 9334): TEE enclaves (TPM, ARM TrustZone) issue EAT/CWT to attest their state.

## Key terms

- **CBOR**: compact binary format, alternative to JSON. Defined by RFC 8949.
- **COSE**: CBOR Object Signing and Encryption. Equivalent of JOSE for CBOR. RFC 9052.
- **CWT**: CBOR Web Token. Binary JWT. RFC 8392.
- **EAT**: Entity Attestation Token. Extension of CWT for device attestation.
- **SUIT**: Software Update for Internet of Things. Uses COSE to sign manifests.
- **CCM**: Counter with CBC-MAC. AEAD encryption mode suited to microcontrollers.
- **MTU**: Maximum Transmission Unit. Maximum size of a packet on a network.

## In iam-pdp

```rust
use iam_pdp::tokens::cwt::{CwtIssuer, CwtValidator, CwtClaims, CoseAlgorithm};

// Issue a signed CWT (for an IoT gateway)
let issuer = CwtIssuer::builder()
    .algorithm(CoseAlgorithm::Es256)
    .private_key(ecdsa_private_key)
    .issuer("urn:iam:example")
    .default_lifetime(Duration::from_secs(3600))
    .build()?;

let claims = CwtClaims::builder()
    .subject("device:sensor-001")
    .audience("urn:api:iot-gateway")
    // Custom claim (private number in the negative range)
    .add_claim(-70000i64, cbor_value!("temperature-sensor"))
    .build();

let cwt_bytes: Vec<u8> = issuer.sign(&claims)?;
// Result: ~80 bytes vs ~200+ for the equivalent JWT

// Validation
let validator = CwtValidator::builder()
    .algorithm(CoseAlgorithm::Es256)
    .public_key(ecdsa_public_key)
    .expected_issuer("urn:iam:example")
    .build()?;

let credential = Credential::CwtToken(cwt_bytes);
let ctx = engine.authenticate(credential).await?;
```

## References

- [RFC 8392 — CWT](https://www.rfc-editor.org/rfc/rfc8392)
- [RFC 9052 — COSE](https://www.rfc-editor.org/rfc/rfc9052)
- [RFC 8949 — CBOR](https://www.rfc-editor.org/rfc/rfc8949)
- [RFC 9334 — EAT (Entity Attestation Token)](https://www.rfc-editor.org/rfc/rfc9334)
- [IETF SUIT — Software Update for IoT](https://datatracker.ietf.org/wg/suit/about/)
- [cbor.io — CBOR tools and resources](https://cbor.io/)
