//! Risk-based / adaptive authentication (feature = "auth-risk").

use crate::error::IamError;
use crate::identity::{context::AuthContext, credential::Credential};

/// A signal observed during an authentication attempt that may indicate elevated risk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskSignal {
    /// The source IP has a poor reputation (blacklisted, Tor exit node, …).
    IpReputation(String),
    /// The login location is anomalous compared to the user's history.
    GeoAnomaly { country: String, city: String },
    /// Too many authentication attempts in a short window.
    VelocityCheck { attempts: u32, window_secs: u64 },
    /// The device fingerprint has not been seen before for this account.
    NewDevice(String),
    /// The login time is outside the user's normal pattern.
    UnusualHour { hour: u8 },
    /// A credential stuffing attack pattern was detected.
    CredentialStuffingPattern,
    /// A bot-like behaviour pattern was observed.
    BotPattern,
    /// A custom, implementation-defined signal.
    Custom(String),
}

/// A numeric risk score in the range `[0, 100]`.
///
/// `0` = no risk detected; `100` = maximum risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RiskScore(pub u8);

impl RiskScore {
    /// The minimum possible risk score (no risk detected).
    pub const ZERO: Self = Self(0);
    /// The maximum possible risk score.
    pub const MAX: Self = Self(100);
}

/// Computes a risk score from contextual signals.
///
/// The engine calls this before or after the primary authenticator to decide
/// whether step-up authentication is needed.
pub trait RiskEngine: Send + Sync {
    /// Evaluate all available signals and return an aggregate risk score.
    fn evaluate(&self, signals: &[RiskSignal]) -> RiskScore;

    /// Collect risk signals for `credential` from the available context.
    ///
    /// Implementations may check IP reputation databases, geo-location APIs,
    /// login history stores, etc.
    fn collect_signals(&self, credential: &Credential) -> Result<Vec<RiskSignal>, IamError>;
}

/// Decides what action to take based on a risk score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdaptiveAction {
    /// Allow the authentication to proceed.
    Allow,
    /// Require an additional authentication factor.
    StepUp,
    /// Block the request entirely.
    Block,
    /// Allow but flag the session for increased monitoring.
    AllowWithMonitoring,
}

/// Policy that maps risk scores to adaptive actions.
#[derive(Debug, Clone)]
pub struct AdaptiveAuthPolicy {
    /// Below this score: allow.
    pub low_threshold: u8,
    /// Between `low_threshold` and `high_threshold`: require step-up.
    /// At or above `high_threshold` the `decide` method returns Block.
    pub high_threshold: u8,
}

impl AdaptiveAuthPolicy {
    /// Decide what to do given a computed risk score.
    pub fn decide(&self, score: RiskScore) -> AdaptiveAction {
        let v = score.0;
        if v < self.low_threshold {
            AdaptiveAction::Allow
        } else if v < self.high_threshold {
            AdaptiveAction::StepUp
        } else {
            AdaptiveAction::Block
        }
    }
}

/// An adaptive authenticator that wraps a base authenticator with risk evaluation.
pub trait AdaptiveAuthenticator: Send + Sync {
    /// Authenticate `credential`, applying the adaptive policy based on risk signals.
    ///
    /// May return [`IamError::MfaRequired`] when step-up is needed, or
    /// [`IamError::AuthenticationFailed`] when the policy says to block.
    fn authenticate_adaptive(
        &self,
        credential: &Credential,
        signals: &[RiskSignal],
    ) -> Result<AuthContext, IamError>;
}
