//! WebAuthn / FIDO2 authenticator traits (feature = "auth-webauthn").

use crate::error::IamError;
use crate::identity::context::AuthContext;

/// An opaque challenge issued by the relying party.
#[derive(Debug, Clone)]
pub struct WebAuthnChallenge {
    /// Raw challenge bytes to embed in the credential creation / request options.
    pub bytes: Vec<u8>,
    /// Username the challenge was issued for.
    pub username: String,
    /// When this challenge expires (Unix seconds).
    pub expires_at: u64,
}

/// Data submitted when registering a new WebAuthn credential.
#[derive(Debug, Clone)]
pub struct WebAuthnRegistration {
    /// The username claiming this credential.
    pub username: String,
    /// Raw CBOR-encoded authenticator attestation response.
    pub attestation_response: Vec<u8>,
    /// The challenge that was embedded in the creation options.
    pub challenge: Vec<u8>,
}

/// Manages WebAuthn registration and authentication flows.
///
/// The relying party generates a challenge, hands it to the client, receives
/// the signed response, and verifies it here.
pub trait WebAuthnAuthenticator: Send + Sync {
    /// Generate a new challenge for `username` and persist it temporarily.
    fn begin_authentication(&self, username: &str) -> Result<WebAuthnChallenge, IamError>;

    /// Verify the authenticator assertion against the stored challenge.
    ///
    /// On success, returns an [`AuthContext`] with the authenticated principal.
    fn complete_authentication(
        &self,
        username: &str,
        response: &[u8],
    ) -> Result<AuthContext, IamError>;

    /// Register a new WebAuthn credential for a user.
    fn register(&self, registration: &WebAuthnRegistration) -> Result<(), IamError>;

    /// Deregister all WebAuthn credentials for a user.
    fn deregister(&self, username: &str) -> Result<(), IamError>;
}
