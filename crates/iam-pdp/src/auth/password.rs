//! Password verification trait.

use crate::error::IamError;

/// Verifies a password against a stored hash.
///
/// Implementations are expected to use a memory-hard KDF such as Argon2id,
/// bcrypt, or scrypt. Plain-text comparison is never acceptable in production.
pub trait PasswordVerifier: Send + Sync {
    /// Return `true` if `password` matches the hash stored for `username`.
    ///
    /// Returns an error only for infrastructure failures; a wrong password
    /// should return `Ok(false)`.
    fn verify(&self, username: &str, password: &str) -> Result<bool, IamError>;

    /// Store or update the hash for `username`.
    ///
    /// The implementation is responsible for choosing and applying the KDF.
    fn set_password(&self, username: &str, password: &str) -> Result<(), IamError>;

    /// Remove the stored hash for `username`, preventing future password logins.
    fn remove_password(&self, username: &str) -> Result<(), IamError>;
}
