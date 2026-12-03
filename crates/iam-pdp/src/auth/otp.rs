//! HOTP / TOTP one-time password traits (feature = "auth-otp").
//!
//! Implements the algorithm families defined in RFC 4226 (HOTP) and RFC 6238 (TOTP).

use crate::error::IamError;

/// Which OTP variant to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpAlgorithm {
    /// HMAC-based OTP (RFC 4226) — counter-based, monotonically incrementing.
    Hotp,
    /// Time-based OTP (RFC 6238) — HOTP with a time-derived counter.
    Totp,
}

/// Configuration for an HOTP credential.
#[derive(Debug, Clone)]
pub struct HotpConfig {
    /// Shared secret (raw bytes, typically 20 bytes for SHA-1).
    pub secret: Vec<u8>,
    /// Current counter value. Must be persisted and incremented on each use.
    pub counter: u64,
    /// Number of digits in each OTP (typically 6 or 8).
    pub digits: u8,
    /// How many future counter values to look ahead when validating.
    pub look_ahead: u8,
}

/// Configuration for a TOTP credential.
#[derive(Debug, Clone)]
pub struct TotpConfig {
    /// Shared secret (raw bytes, typically 20 bytes for SHA-1).
    pub secret: Vec<u8>,
    /// Time step in seconds (RFC 6238 default: 30).
    pub period: u64,
    /// Number of digits in each OTP (typically 6).
    pub digits: u8,
    /// How many time steps before/after to accept for clock skew.
    pub skew: u8,
}

/// Verifies one-time passwords for a given username.
///
/// Implementations persist the per-user secret and (for HOTP) the counter.
pub trait OtpVerifier: Send + Sync {
    /// Return `true` if `code` is valid for `username` at the given Unix timestamp.
    ///
    /// For HOTP, the implementation must advance the counter after a successful
    /// verification. For TOTP, `now_secs` is used to derive the current time step.
    fn verify(&self, username: &str, code: &str, now_secs: u64) -> Result<bool, IamError>;

    /// Register or replace the OTP configuration for `username`.
    fn set_hotp_config(&self, username: &str, config: HotpConfig) -> Result<(), IamError>;

    /// Register or replace the TOTP configuration for `username`.
    fn set_totp_config(&self, username: &str, config: TotpConfig) -> Result<(), IamError>;

    /// Remove all OTP credentials for `username`.
    fn remove(&self, username: &str) -> Result<(), IamError>;
}
