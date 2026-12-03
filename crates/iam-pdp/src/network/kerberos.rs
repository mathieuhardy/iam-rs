//! Kerberos v5 authenticator traits (feature = "network-kerberos").

use crate::error::IamError;
use crate::identity::context::AuthContext;

/// A Kerberos principal name in the form `primary/instance@REALM`.
///
/// Examples: `alice@EXAMPLE.COM`, `HTTP/api.example.com@EXAMPLE.COM`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KerberosPrincipal {
    /// Primary component of the principal (username or service name).
    pub primary: String,
    /// Optional instance (hostname for service principals).
    pub instance: Option<String>,
    /// Kerberos realm (uppercased DNS domain).
    pub realm: String,
}

impl KerberosPrincipal {
    /// Format the principal as `primary[@instance]@REALM`.
    pub fn to_string_form(&self) -> String {
        match &self.instance {
            Some(inst) => format!("{}/{inst}@{}", self.primary, self.realm),
            None => format!("{}@{}", self.primary, self.realm),
        }
    }
}

/// A Kerberos service ticket (Ticket-Granting Ticket or service ticket).
#[derive(Debug, Clone)]
pub struct ServiceTicket {
    /// The principal the ticket was issued to.
    pub client: KerberosPrincipal,
    /// The service the ticket is for.
    pub service: KerberosPrincipal,
    /// The raw ticket bytes (ASN.1 DER).
    pub ticket_bytes: Vec<u8>,
    /// The session key associated with this ticket.
    pub session_key: Vec<u8>,
    /// When the ticket expires (Unix seconds).
    pub expires_at: u64,
    /// Whether the ticket is forwardable.
    pub forwardable: bool,
    /// Whether the ticket is renewable.
    pub renewable: bool,
}

/// A Kerberos authenticator for Kerberos v5 (RFC 4120).
pub trait KerberosAuthenticator: Send + Sync {
    /// Request a Ticket-Granting Ticket (TGT) using a password (AS-REQ / AS-REP).
    fn request_tgt(
        &self,
        principal: &KerberosPrincipal,
        password: &str,
    ) -> Result<ServiceTicket, IamError>;

    /// Request a service ticket from the KDC (TGS-REQ / TGS-REP).
    fn request_service_ticket(
        &self,
        tgt: &ServiceTicket,
        service: &KerberosPrincipal,
    ) -> Result<ServiceTicket, IamError>;

    /// Validate a Kerberos authenticator (AP-REQ) presented by a client.
    ///
    /// Returns an [`AuthContext`] for the authenticated client.
    fn validate_ticket(&self, ap_req_bytes: &[u8]) -> Result<AuthContext, IamError>;

    /// Renew an existing renewable ticket.
    fn renew_ticket(&self, ticket: &ServiceTicket) -> Result<ServiceTicket, IamError>;

    /// Destroy a ticket (invalidate it on the KDC).
    fn destroy_ticket(&self, ticket: &ServiceTicket) -> Result<(), IamError>;
}
