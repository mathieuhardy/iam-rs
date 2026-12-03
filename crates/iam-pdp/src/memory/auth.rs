//! In-memory authenticator implementations for testing.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::auth::password::PasswordVerifier;
use crate::auth::Authenticator;
use crate::error::IamError;
use crate::identity::{
    context::{AuthContext, ClaimSet},
    credential::Credential,
    principal::{Principal, PrincipalKind},
};

// ---------------------------------------------------------------------------
// MemoryPasswordVerifier
// ---------------------------------------------------------------------------

/// An in-memory password store that keeps plaintext passwords for testing.
///
/// Never use in production.
#[derive(Debug, Default)]
pub struct MemoryPasswordVerifier {
    /// username → plaintext password
    passwords: Mutex<HashMap<String, String>>,
}

impl MemoryPasswordVerifier {
    /// Create an empty verifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-populate a username/password pair.
    pub fn with_user(self, username: impl Into<String>, password: impl Into<String>) -> Self {
        {
            let mut guard = self.passwords.lock().expect("lock poisoned");
            guard.insert(username.into(), password.into());
        }
        self
    }
}

impl PasswordVerifier for MemoryPasswordVerifier {
    fn verify(&self, username: &str, password: &str) -> Result<bool, IamError> {
        let guard = self
            .passwords
            .lock()
            .map_err(|_| IamError::Internal("password store lock poisoned".into()))?;
        Ok(guard.get(username).map(|p| p == password).unwrap_or(false))
    }

    fn set_password(&self, username: &str, password: &str) -> Result<(), IamError> {
        let mut guard = self
            .passwords
            .lock()
            .map_err(|_| IamError::Internal("password store lock poisoned".into()))?;
        guard.insert(username.to_owned(), password.to_owned());
        Ok(())
    }

    fn remove_password(&self, username: &str) -> Result<(), IamError> {
        let mut guard = self
            .passwords
            .lock()
            .map_err(|_| IamError::Internal("password store lock poisoned".into()))?;
        guard.remove(username);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// MemoryOtpVerifier
// ---------------------------------------------------------------------------

/// An in-memory OTP verifier that accepts a fixed 6-digit code per user.
///
/// For tests only. The "code" for user `foo` is always the value stored
/// via [`MemoryOtpVerifier::set_code`].
#[derive(Debug, Default)]
pub struct MemoryOtpVerifier {
    /// username → expected code (plain string)
    codes: Mutex<HashMap<String, String>>,
}

impl MemoryOtpVerifier {
    /// Create an empty OTP verifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set a fixed code for `username`.
    pub fn set_code(&self, username: &str, code: &str) -> Result<(), IamError> {
        let mut guard = self
            .codes
            .lock()
            .map_err(|_| IamError::Internal("OTP store lock poisoned".into()))?;
        guard.insert(username.to_owned(), code.to_owned());
        Ok(())
    }

    /// Verify an OTP code for `username`.
    pub fn verify(&self, username: &str, code: &str) -> Result<bool, IamError> {
        let guard = self
            .codes
            .lock()
            .map_err(|_| IamError::Internal("OTP store lock poisoned".into()))?;
        Ok(guard.get(username).map(|c| c == code).unwrap_or(false))
    }
}

// ---------------------------------------------------------------------------
// MemoryAuthenticator
// ---------------------------------------------------------------------------

/// An in-memory [`Authenticator`] that handles `Password` and `Otp` credentials.
///
/// Uses [`MemoryPasswordVerifier`] and [`MemoryOtpVerifier`] internally.
#[derive(Debug, Default)]
pub struct MemoryAuthenticator {
    passwords: MemoryPasswordVerifier,
    otp: MemoryOtpVerifier,
}

impl MemoryAuthenticator {
    /// Create a new, empty authenticator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a username/password pair.
    pub fn add_user(
        &self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<(), IamError> {
        self.passwords
            .set_password(&username.into(), &password.into())
    }

    /// Register a fixed OTP code for a user.
    pub fn add_otp_code(
        &self,
        username: impl Into<String>,
        code: impl Into<String>,
    ) -> Result<(), IamError> {
        self.otp.set_code(&username.into(), &code.into())
    }

    fn make_context(&self, username: &str) -> AuthContext {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut claims = ClaimSet::new();
        claims.insert("sub".into(), username.to_owned());

        AuthContext {
            principal: Principal::new(username, PrincipalKind::User),
            claims,
            authenticated_at: now,
            expires_at: Some(now + 3600),
            session_id: None,
            #[cfg(feature = "assurance")]
            assurance: None,
        }
    }
}

impl Authenticator for MemoryAuthenticator {
    fn accepts(&self, credential: &Credential) -> bool {
        matches!(
            credential,
            Credential::Password { .. } | Credential::Otp { .. }
        )
    }

    fn authenticate(&self, credential: &Credential) -> Result<AuthContext, IamError> {
        match credential {
            Credential::Password { username, password } => {
                let ok = self.passwords.verify(username, password)?;
                if ok {
                    Ok(self.make_context(username))
                } else {
                    Err(IamError::AuthenticationFailed(format!(
                        "wrong password for '{username}'"
                    )))
                }
            }
            Credential::Otp { username, code } => {
                let ok = self.otp.verify(username, code)?;
                if ok {
                    Ok(self.make_context(username))
                } else {
                    Err(IamError::AuthenticationFailed(format!(
                        "wrong OTP for '{username}'"
                    )))
                }
            }
            other => Err(IamError::InvalidCredential(format!(
                "MemoryAuthenticator does not handle {:?}",
                std::mem::discriminant(other)
            ))),
        }
    }
}
