# NIST SP 800-63: Digital Identity Guidelines

## What is it?

**NIST SP 800-63** (Digital Identity Guidelines) is the reference publication of the National
Institute of Standards and Technology defining the trust levels and requirements for digital
identity systems in the United States. It has become a global reference, widely adopted outside the
United States.

Revision B (SP 800-63-3) is the current version (2017, with addenda in 2020). Revision C (SP
800-63-4) is being finalized (2024-2025) and introduces significant updates for passkeys, remote
digital identity, and biometric recommendations.

**SP 800-63 is made up of 4 volumes:**
- **SP 800-63**: overview and high-level requirements.
- **SP 800-63A**: Identity Assurance (IAL) — how to prove an individual's identity.
- **SP 800-63B**: Authentication and Lifecycle (AAL) — how to authenticate the proven identity.
- **SP 800-63C**: Federation Assurance (FAL) — how to federate identities between systems.

## IAL: Identity Assurance Level

IALs define the level of confidence in the **proof that the claimed identity corresponds to a real
person**.

### IAL1: No identity verification

```
Requirement: the user self-asserts their identity.
             No verification of their real identity.
           
Usage: forum accounts, low-risk services,
       access to public resources.
       
Example: "Create an account with email + password"
         → email verified by link, identity not proven.
```

### IAL2: Remote or in-person identity verification

```
Requirement: the identity is verified through documentary evidence
             (government-issued ID).
           
Verification methods:
  - In person: a human agent checks the ID document
  - Remotely : photo of the document + selfie + comparison algorithm
               (AI face match)
  
Usage: financial services, healthcare, e-government.

Example: "Verify your identity with your national ID card"
         → Photo + selfie upload, ML verification.
```

### IAL3: In-person verification with biometrics

```
Requirement: physical in-person verification, with collection
             of biometric data (fingerprints).
           
Usage: access to highly sensitive services (biometric
       driver's licenses, CAC/PIV enrollment for the US government).
```

## AAL: Authentication Assurance Level

AALs define the **strength of the authentication process** for each session. This is the most
important level for `iam-pdp`.

### AAL1: Single-factor authentication

```
Requirement: a single authentication factor. Can be:
  - Something you know (password, PIN)
  - Something you have (software OTP, if no hardware binding)
  
Attack tolerance:
  ✓ Resists online attacks (rate limiting)
  ✗ Does not resist offline attacks on stolen secrets
  ✗ Does not resist phishing (OTP can be phished)

Accepted methods:
  - Password
  - Software OTP (Google Authenticator)
  - Software cryptographic authenticator (no hardware)
  
Required protections:
  - HTTPS mandatory
  - Rate limiting on attempts
  - Password check against compromised lists (HIBP)
```

### AAL2: Multi-factor authentication

```
Requirement: two distinct factors among:
  - Memorized secret (password, PIN)
  - Possession (hardware OTP, MFA app bound to a device)
  - Biometrics (fingerprint, face — only with local verification)
  
Attack tolerance:
  ✓ Resists online attacks
  ✓ Resists compromise of the password alone
  ✗ Software OTPs remain vulnerable to real-time phishing
  
Accepted methods for the second factor:
  - Hardware-based OTP (TOTP on a physical device)
  - FIDO2 with User Presence (UP) only
  - Multi-factor cryptographic authenticator (secure software)
  - Push notification via authenticated mobile app
  
Technical requirements:
  - Session idle timeout: 30 minutes max (depending on sensitivity)
  - Re-auth after 12 hours (depending on sensitivity)
  - Resistance to man-in-the-middle (MITM) attacks if FIDO2 required
```

### AAL3: Strong authentication with hardware

```
Requirement: hardware authenticator + cryptographic proof
             of possession. The highest level.
           
Attack tolerance:
  ✓ Resists online and offline attacks
  ✓ Resists phishing (FIDO2 with domain verification)
  ✓ Resists man-in-the-middle attacks (key bound to the domain)
  
Accepted methods:
  - FIDO2 / WebAuthn with User Verification (UV=true):
    YubiKey, TPM, Windows Hello, TouchID
  - Client certificates on smartcard / hardware token
  - Multi-channel authentication (one factor via a different channel)
  
Technical requirements:
  - Authenticator must be FIDO2 certified (level 2+) or
    be based on tamper-resistant hardware
  - Re-auth required after 15 minutes of inactivity
  - Absolute session timeout: 12 hours
  - Cryptographically bound to the verifier identifier (anti-phishing)
```

## FAL: Federation Assurance Level

FALs define the level of trust in a federated assertion (OIDC token, SAML assertion...).

### FAL1: Bearer assertion

```
The assertion can be presented by anyone who obtained it.
Like a bus ticket: valid for whoever presents it.

→ Standard JWT (OAuth 2.0 access token)
→ Risk: token leakage (logs, referrer headers, XSS)
```

### FAL2: Assertion bound to the verifier

```
The assertion is bound to the presenter's public key.
Only the holder of the private key can use it.

→ DPoP (Demonstrating Proof of Possession, RFC 9449)
→ MTLS-bound tokens (RFC 8705)
```

### FAL3: Encrypted + bound assertion

```
The assertion is encrypted for the recipient + bound.

→ JWE (encrypted JWT) + key binding
→ Highest level, rarely required
```

## AAL → Methods mapping

```
┌──────────────────────────────────────────────────────────────────┐
│                     Authentication method                        │
├─────────────────────────────────────┬──────┬──────┬─────────────┤
│                                     │ AAL1 │ AAL2 │    AAL3     │
├─────────────────────────────────────┼──────┼──────┼─────────────┤
│ Password only                       │  ✓   │      │             │
│ Software OTP (TOTP)                 │  ✓   │  ✓   │             │
│ OTP + password                      │      │  ✓   │             │
│ FIDO2 (UP only, no PIN)            │  ✓   │  ✓   │             │
│ FIDO2 (UV + PIN or biometrics)     │      │  ✓   │  ✓          │
│ FIDO2 on certified hardware + UV   │      │      │  ✓          │
│ Client certificate (soft)           │  ✓   │  ✓   │             │
│ Client certificate (hardware/HSM)   │      │  ✓   │  ✓          │
└─────────────────────────────────────┴──────┴──────┴─────────────┘
```

## Application in iam-pdp

```rust
use iam_pdp::assurance::{
    AalLevel, IalLevel, FalLevel, AssuranceRequirement,
};

// Define a resource's assurance requirements
let admin_requirement = AssuranceRequirement {
    minimum_aal: AalLevel::Aal2,
    minimum_ial: IalLevel::Ial1,  // unproven identity OK for internal admin
    minimum_fal: FalLevel::Fal1,
};

let medical_requirement = AssuranceRequirement {
    minimum_aal: AalLevel::Aal3,     // hardware token mandatory
    minimum_ial: IalLevel::Ial2,     // verified identity
    minimum_fal: FalLevel::Fal2,     // bound token
};

// Check in iam-pdp
let ctx: AuthContext = engine.authenticate(credential).await?;

if ctx.assurance_level() < admin_requirement.minimum_aal {
    return Err(IamError::StepUpRequired(admin_requirement.minimum_aal));
}

// Configure a route with an AAL requirement
let engine = IamEngine::builder()
    .route_requirement("/api/admin/*", admin_requirement)
    .route_requirement("/api/medical/*", medical_requirement)
    .build()?;

// The engine automatically checks the AAL during authorization
// and returns Decision::StepUp if insufficient
```

## References

- [NIST SP 800-63-3 — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/)
- [NIST SP 800-63A — Identity Proofing](https://pages.nist.gov/800-63-3/sp800-63a.html)
- [NIST SP 800-63B — Authentication](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [NIST SP 800-63C — Federation](https://pages.nist.gov/800-63-3/sp800-63c.html)
- [NIST SP 800-63-4 (Draft)](https://pages.nist.gov/800-63-4/)
- [ANSSI — Authentication
  recommendations](https://www.ssi.gouv.fr/guide/recommandations-relatives-a-lauthentification-multifacteur-et-aux-mots-de-passe/)
