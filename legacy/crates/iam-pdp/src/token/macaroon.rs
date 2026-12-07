//! Macaroon capability delegation traits (feature = "token-macaroon").
//!
//! Macaroons are bearer tokens that support contextual attenuation: the holder
//! can restrict a macaroon before passing it on, but cannot remove restrictions.

use super::IssuedToken;
use crate::error::IamError;
use crate::identity::context::AuthContext;

/// A restriction attached to a macaroon.
#[derive(Debug, Clone)]
pub enum Caveat {
    /// A first-party caveat is verified by the issuing service itself.
    ///
    /// The `predicate` is an opaque string interpreted by the verifier (e.g.
    /// `"action = read"`, `"exp < 1700000000"`).
    FirstParty { predicate: String },

    /// A third-party caveat must be discharged by an external service.
    ///
    /// The third party issues a discharge macaroon that satisfies the caveat.
    ThirdParty {
        /// The location (URL) of the third-party discharge service.
        location: String,
        /// An opaque identifier communicated to the third party.
        identifier: Vec<u8>,
        /// Encrypted root key for the discharge macaroon.
        verification_key: Vec<u8>,
    },
}

/// A set of attenuations (caveats) to apply to a macaroon before forwarding it.
#[derive(Debug, Clone, Default)]
pub struct Attenuation {
    /// Ordered list of caveats to add.
    pub caveats: Vec<Caveat>,
}

impl Attenuation {
    /// Add a first-party caveat.
    pub fn add_first_party(mut self, predicate: impl Into<String>) -> Self {
        self.caveats.push(Caveat::FirstParty {
            predicate: predicate.into(),
        });
        self
    }
}

/// Issues macaroons.
pub trait MacaroonIssuer: Send + Sync {
    /// Issue a root macaroon from an authentication context.
    fn issue_macaroon(&self, context: &AuthContext) -> Result<IssuedToken, IamError>;

    /// Attenuate an existing macaroon by appending the given caveats.
    ///
    /// Returns the attenuated token; the original is unmodified.
    fn attenuate(&self, token: &str, attenuation: &Attenuation) -> Result<IssuedToken, IamError>;
}

/// Verifies macaroons and their caveats.
pub trait MacaroonVerifier: Send + Sync {
    /// Verify a macaroon's HMAC chain and all attached caveats.
    ///
    /// For third-party caveats, the caller must supply discharge macaroons in
    /// `discharges`.
    fn verify(&self, token: &str, discharges: &[&str]) -> Result<AuthContext, IamError>;
}
