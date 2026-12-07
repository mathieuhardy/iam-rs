//! NIST SP 800-63 assurance levels.
//!
//! This module models the three assurance dimensions defined by NIST:
//!
//! - **IAL** (Identity Assurance Level) — strength of identity proofing (SP 800-63A).
//! - **AAL** (Authenticator Assurance Level) — strength of the authentication mechanism (SP 800-63B).
//! - **FAL** (Federation Assurance Level) — strength of the federation assertion (SP 800-63C).

/// Identity Assurance Level (NIST SP 800-63A).
///
/// Describes how rigorously the claimed identity was proofed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ial {
    /// No identity proofing. Self-asserted attributes only.
    Ial1 = 1,
    /// Remote or in-person proofing with document verification.
    Ial2 = 2,
    /// In-person proofing with biometric binding.
    Ial3 = 3,
}

/// Authenticator Assurance Level (NIST SP 800-63B).
///
/// Describes the strength of the authentication process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Aal {
    /// Single factor (password, PIN, or equivalent).
    Aal1 = 1,
    /// Two factors; possession-based second factor.
    Aal2 = 2,
    /// Hardware-bound cryptographic authenticator (phishing-resistant).
    Aal3 = 3,
}

/// Federation Assurance Level (NIST SP 800-63C).
///
/// Describes the strength of the federation assertion binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fal {
    /// Signed assertion; bearer presentation allowed.
    Fal1 = 1,
    /// Signed assertion with holder-of-key binding.
    Fal2 = 2,
}

/// A concrete assurance level achieved during an authentication event.
#[derive(Debug, Clone)]
pub struct AssuranceLevel {
    /// Identity proofing level.
    pub ial: Ial,
    /// Authentication strength level.
    pub aal: Aal,
    /// Federation assertion level, if applicable.
    pub fal: Option<Fal>,
}

/// Minimum assurance levels required to access a protected resource.
#[derive(Debug, Clone)]
pub struct AssuranceRequirement {
    /// Minimum identity proofing level.
    pub min_ial: Ial,
    /// Minimum authentication strength level.
    pub min_aal: Aal,
    /// Minimum federation assertion level, if federation is involved.
    pub min_fal: Option<Fal>,
}

impl AssuranceRequirement {
    /// Return `true` if `level` satisfies every dimension of this requirement.
    pub fn is_satisfied_by(&self, level: &AssuranceLevel) -> bool {
        let ial_ok = level.ial >= self.min_ial;
        let aal_ok = level.aal >= self.min_aal;
        let fal_ok = match self.min_fal {
            None => true,
            Some(min_fal) => level.fal.map(|f| f >= min_fal).unwrap_or(false),
        };
        ial_ok && aal_ok && fal_ok
    }
}
