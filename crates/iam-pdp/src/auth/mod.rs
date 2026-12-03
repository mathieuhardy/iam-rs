//! Authentication traits.
//!
//! An [`Authenticator`] validates a [`Credential`] and, on success, returns an
//! [`AuthContext`] describing the authenticated principal.

use crate::error::IamError;
use crate::identity::{context::AuthContext, credential::Credential};

#[cfg(feature = "auth-webauthn")]
pub mod webauthn;

#[cfg(feature = "auth-otp")]
pub mod otp;

#[cfg(feature = "auth-certificate")]
pub mod certificate;

#[cfg(feature = "auth-risk")]
pub mod risk;

// password is always available as a building block when the auth module is compiled
pub mod password;

/// Verifies a credential and returns an authentication context.
///
/// A single application may chain multiple authenticators; the engine tries each
/// in order and uses the first one that [`accepts`][Authenticator::accepts] the
/// presented credential.
pub trait Authenticator: Send + Sync {
    /// Validate the credential and return an [`AuthContext`] on success.
    ///
    /// Returns [`IamError::AuthenticationFailed`] when the credential is
    /// syntactically correct but could not be verified.
    fn authenticate(&self, credential: &Credential) -> Result<AuthContext, IamError>;

    /// Return `true` if this authenticator is able to process `credential`.
    ///
    /// The engine calls this before [`authenticate`][Authenticator::authenticate]
    /// to route credentials to the right handler without trying all of them.
    fn accepts(&self, credential: &Credential) -> bool;
}
