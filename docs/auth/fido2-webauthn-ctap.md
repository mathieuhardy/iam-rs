# FIDO2, WebAuthn and CTAP

## What is it?

**FIDO2** is a strong passwordless authentication standard developed by the **FIDO Alliance** (Fast
IDentity Online), a consortium founded in 2012 bringing together Google, Microsoft, Apple, Yubico,
and others. FIDO2 is made up of two complementary protocols:

- **WebAuthn** (Web Authentication): W3C specification defining the browser-side JavaScript API for
  creating and using cryptographic keys.
- **CTAP** (Client-to-Authenticator Protocol): FIDO Alliance protocol defining the communication
  between the browser/OS and the physical authenticator (YubiKey, TPM, etc.).

### History

- **2014**: FIDO U2F (Universal 2nd Factor) — hardware keys as a second factor. Based on a simple
  ECC challenge-response.
- **2018**: FIDO2 / WebAuthn — generalization to passwordless authentication. CTAP2 replaces
  CTAP1/U2F.
- **2022**: Passkeys — consumer implementation by Apple, Google, Microsoft. Passkeys are FIDO2
  credentials synced across devices.

## How it works

### Overall architecture

```
┌────────────────┐    WebAuthn API    ┌───────────────────────┐
│    Browser     │ ◄────────────────► │   Server (Relying     │
│   (Client)     │                    │   Party / RP)         │
│                │                    └───────────────────────┘
│  ┌──────────┐  │
│  │ WebAuthn │  │    CTAP2 (USB/NFC/BLE)
│  │   API    │  │
│  └────┬─────┘  │
└───────┼────────┘
        │
        ▼
┌───────────────┐
│ Authenticator │
│  (YubiKey,    │
│  Touch ID,    │
│  Windows Helo)│
└───────────────┘
```

### Registration flow (enrollment)

```
Client (Browser)                    RP Server               Authenticator
      │                                 │                         │
      │  1. Start enrollment            │                         │
      │ ──────────────────────────────► │                         │
      │                                 │                         │
      │  2. PublicKeyCredentialCreation │                         │
      │     Options (challenge, rpId,   │                         │
      │     userInfo, pubKeyParams)     │                         │
      │ ◄─────────────────────────────  │                         │
      │                                 │                         │
      │  3. navigator.credentials       │                         │
      │     .create(options)            │                         │
      │ ──────────────────────────────────────────────────────► │
      │                                 │  4. Generates key pair  │
      │                                 │     Signs attestation   │
      │  5. AuthenticatorAttestationRsp │                         │
      │ ◄────────────────────────────────────────────────────── │
      │                                 │                         │
      │  6. Send the response to RP     │                         │
      │ ──────────────────────────────► │                         │
      │                                 │  7. Verify attestation  │
      │                                 │     Store credential    │
      │  8. Enrollment successful       │                         │
      │ ◄─────────────────────────────  │                         │
```

### Authentication flow

```
Client (Browser)                    RP Server               Authenticator
      │                                 │                         │
      │  1. Start authentication        │                         │
      │ ──────────────────────────────► │                         │
      │                                 │                         │
      │  2. PublicKeyCredentialRequest  │                         │
      │     Options (challenge, rpId,   │                         │
      │     allowCredentials)           │                         │
      │ ◄─────────────────────────────  │                         │
      │                                 │                         │
      │  3. navigator.credentials       │                         │
      │     .get(options)               │                         │
      │ ──────────────────────────────────────────────────────► │
      │                                 │  4. Checks presence     │
      │                                 │     (PIN/biometrics)    │
      │                                 │     Signs the challenge │
      │  5. AuthenticatorAssertionRsp   │                         │
      │ ◄────────────────────────────────────────────────────── │
      │                                 │                         │
      │  6. Send the response to RP     │                         │
      │ ──────────────────────────────► │                         │
      │                                 │  7. Verify signature    │
      │                                 │     with public key     │
      │  8. Authentication successful   │     stored              │
      │ ◄─────────────────────────────  │                         │
```

### Authenticator types

**Platform authenticators** (built into the device):
- Windows Hello (TPM + PIN/fingerprint/face)
- Apple Touch ID / Face ID
- Android biometrics

**Cross-platform authenticators** (portable):
- YubiKey (USB-A, USB-C, NFC)
- Google Titan Key
- Nitrokey FIDO2

## What is it used for?

- **Passwordless authentication**: the user never has a password to remember.
- **Strong second factor**: replaces TOTP/SMS with a cryptographic challenge.
- **Anti-phishing protection**: the key is bound to the exact domain (`rpId`). A phishing site
  `g00gle.com` cannot use the credentials of `google.com`.
- **Protection against replay attacks**: each authentication uses a unique, single-use challenge.

## Key terms

- **Relying Party (RP)**: the website or application that wants to authenticate the user.
- **rpId**: RP identifier (generally the domain, e.g. `example.com`). Cryptographically bound to the
  credentials.
- **Credential ID**: opaque identifier of a FIDO2 credential, stored server-side.
- **Attestation**: proof that the authenticator is what it claims to be. Types: `none`, `indirect`
  (via FIDO MDS), `direct` (manufacturer certificate).
- **Assertion**: proof that a user holds the private key associated with a registered credential.
- **User Presence (UP)**: the user physically touched the authenticator.
- **User Verification (UV)**: the user proved their identity (PIN, biometrics) to the authenticator.
- **Passkey**: FIDO2 credential synced via the cloud (iCloud Keychain, Google Password Manager).
- **CBOR**: binary serialization format used by CTAP2 and WebAuthn for binary data.

## In iam-pdp

```rust
use iam_pdp::auth::fido2::{
    Fido2Authenticator, RegistrationOptions, RegistrationResponse,
    AuthenticationOptions, AuthenticationResponse,
};
use iam_pdp::{IamEngine, Credential};

// --- Enrollment ---

// Generate the enrollment options (to send to the browser)
let registration_options: RegistrationOptions = engine
    .fido2()
    .begin_registration(
        user_id,
        user_name,
        // Require user verification (PIN/biometrics)
        UserVerification::Required,
    )
    .await?;

// After the browser has responded
let credential_id = engine
    .fido2()
    .finish_registration(user_id, registration_response)
    .await?;

// --- Authentication ---

// Generate the challenge (to send to the browser)
let auth_options: AuthenticationOptions = engine
    .fido2()
    .begin_authentication(user_id)
    .await?;

// Verify the browser's response
let credential = Credential::Fido2Assertion(assertion_response);
let ctx = engine.authenticate(credential).await?;
// ctx.assurance_level() == AssuranceLevel::Aal2 (if UV=true)
// ctx.assurance_level() == AssuranceLevel::Aal1 (if UV=false, UP only)
```

## References

- [WebAuthn Level 3 — W3C](https://www.w3.org/TR/webauthn-3/)
- [CTAP 2.1 — FIDO
  Alliance](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html)
- [FIDO2 Overview — FIDO Alliance](https://fidoalliance.org/fido2/)
- [Passkeys.dev — Technical guide to passkeys](https://passkeys.dev/)
- [FIDO MDS (Metadata Service)](https://fidoalliance.org/metadata/)
