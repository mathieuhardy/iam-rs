//! RADIUS (Remote Authentication Dial-In User Service) traits — RFC 2865 (feature = "network-radius").

use crate::error::IamError;
use crate::identity::context::AuthContext;
use std::net::Ipv4Addr;

/// Selected RADIUS attribute types (RFC 2865 / RFC 2866 / RFC 2868).
///
/// This enum covers the most commonly used attributes. Implementations can
/// add vendor-specific attributes via the `VendorSpecific` variant.
#[derive(Debug, Clone)]
pub enum RadiusAttribute {
    /// User-Name (1) — the name of the user to be authenticated.
    UserName(String),
    /// User-Password (2) — encrypted user password.
    UserPassword(Vec<u8>),
    /// CHAP-Password (3) — CHAP hashed password.
    ChapPassword(Vec<u8>),
    /// NAS-IP-Address (4) — IP address of the NAS.
    NasIpAddress(Ipv4Addr),
    /// NAS-Port (5) — port of the NAS.
    NasPort(u32),
    /// Service-Type (6) — type of service requested.
    ServiceType(u32),
    /// Framed-Protocol (7) — the framing protocol.
    FramedProtocol(u32),
    /// Reply-Message (18) — message to display to the user.
    ReplyMessage(String),
    /// State (24) — continuation token between Access-Challenge / Access-Request.
    State(Vec<u8>),
    /// Session-Timeout (27) — maximum number of seconds for the session.
    SessionTimeout(u32),
    /// Idle-Timeout (28) — maximum number of seconds the session may be idle.
    IdleTimeout(u32),
    /// Called-Station-Id (30) — the NAS device identifier.
    CalledStationId(String),
    /// Calling-Station-Id (31) — identifier of the caller (MAC address, phone number, …).
    CallingStationId(String),
    /// NAS-Identifier (32) — NAS identifier string.
    NasIdentifier(String),
    /// EAP-Message (79) — encapsulates an EAP packet.
    EapMessage(Vec<u8>),
    /// Message-Authenticator (80) — HMAC-MD5 integrity check.
    MessageAuthenticator(Vec<u8>),
    /// Vendor-Specific (26) — vendor-specific attribute.
    VendorSpecific { vendor_id: u32, data: Vec<u8> },
}

/// A RADIUS packet (Access-Request, Access-Accept, Access-Reject, Accounting-Request, …).
#[derive(Debug, Clone)]
pub struct RadiusPacket {
    /// RADIUS packet code (1 = Access-Request, 2 = Access-Accept, 3 = Access-Reject, …).
    pub code: u8,
    /// Packet identifier (matches request to response).
    pub identifier: u8,
    /// Authenticator (16 bytes).
    pub authenticator: [u8; 16],
    /// List of attributes in this packet.
    pub attributes: Vec<RadiusAttribute>,
}

/// A RADIUS client for AAA (Authentication, Authorization, Accounting).
pub trait RadiusClient: Send + Sync {
    /// Send an Access-Request and return an authenticated context on success.
    fn authenticate(&self, request: &RadiusPacket) -> Result<AuthContext, IamError>;

    /// Send an Authorization request and return the response attributes.
    fn authorize(&self, request: &RadiusPacket) -> Result<Vec<RadiusAttribute>, IamError>;

    /// Send an Accounting-Request (Start, Stop, or Interim-Update).
    fn account(&self, request: &RadiusPacket) -> Result<(), IamError>;

    /// Build a raw Access-Request packet for a given username and password.
    fn build_access_request(
        &self,
        username: &str,
        password: &str,
        nas_id: Option<&str>,
    ) -> Result<RadiusPacket, IamError>;
}
