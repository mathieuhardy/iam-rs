//! IEEE 802.1X / EAP authenticator traits (feature = "network-dot1x").

use crate::error::IamError;
use crate::identity::context::AuthContext;

/// EAP (Extensible Authentication Protocol) method types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EapMethod {
    /// EAP-TLS — certificate-based mutual authentication (RFC 5216).
    TlsEap,
    /// EAP-TTLS — tunnelled authentication (RFC 5281).
    Ttls,
    /// PEAP — Protected EAP (Microsoft / Cisco / RSA).
    Peap,
    /// EAP-FAST — Flexible Authentication via Secure Tunnelling (RFC 4851).
    Fast,
    /// EAP-PWD — password-based authentication (RFC 5931).
    Pwd,
    /// EAP-SIM — GSM SIM-card-based authentication (RFC 4186).
    Sim,
    /// EAP-AKA — UMTS AKA-based authentication (RFC 4187).
    Aka,
}

/// The identity presented at the beginning of an EAP exchange.
#[derive(Debug, Clone)]
pub struct EapIdentity {
    /// The NAI (Network Access Identifier) or username.
    pub identity: String,
    /// Anonymous outer identity used in tunnelled methods (e.g. `"anonymous@realm.example"`).
    pub anonymous_identity: Option<String>,
}

/// One round of an EAP challenge-response exchange.
#[derive(Debug, Clone)]
pub struct EapExchange {
    /// EAP method being negotiated.
    pub method: EapMethod,
    /// The challenge sent by the authenticator to the peer.
    pub challenge: Vec<u8>,
    /// The peer's response to the challenge.
    pub response: Vec<u8>,
}

/// An 802.1X authenticator (the network device that relays EAP to a backend RADIUS server).
pub trait Dot1xAuthenticator: Send + Sync {
    /// Begin an EAP authentication exchange for the given peer identity.
    ///
    /// Returns the initial EAP-Request/Identity challenge.
    fn begin(&self, peer_identity: &EapIdentity) -> Result<EapExchange, IamError>;

    /// Process one EAP response and return the next challenge, or finish the exchange.
    ///
    /// Returns `Ok(None)` when the authentication is complete (success or failure
    /// will be indicated in the final `AuthContext` or error).
    fn process_response(&self, exchange: &EapExchange) -> Result<Option<EapExchange>, IamError>;

    /// Finalise the EAP exchange and return the authenticated context.
    fn finish(&self, identity: &EapIdentity) -> Result<AuthContext, IamError>;
}
