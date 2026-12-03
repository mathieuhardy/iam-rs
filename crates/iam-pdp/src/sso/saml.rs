//! SAML 2.0 traits (feature = "sso-saml").

use crate::error::IamError;
use crate::identity::context::AuthContext;
use std::collections::HashMap;

/// SAML 2.0 binding type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamlBinding {
    /// HTTP Redirect binding — message encoded in the query string.
    Redirect,
    /// HTTP POST binding — message in a form field.
    Post,
    /// SOAP binding (used for ECP and artifact resolution).
    Soap,
    /// Artifact binding — only an artifact reference is transferred.
    Artifact,
}

/// A SAML 2.0 NameID (the principal identifier within an assertion).
#[derive(Debug, Clone)]
pub struct SamlNameId {
    /// The NameID value.
    pub value: String,
    /// The NameID format URI (e.g. `urn:oasis:names:tc:SAML:2.0:nameid-format:transient`).
    pub format: Option<String>,
    /// The service provider's NameID qualifier, if any.
    pub sp_name_qualifier: Option<String>,
}

/// A parsed and (optionally) verified SAML 2.0 assertion.
#[derive(Debug, Clone)]
pub struct SamlAssertion {
    /// The unique identifier of this assertion.
    pub id: String,
    /// The entity that issued the assertion.
    pub issuer: String,
    /// The subject of the assertion.
    pub name_id: SamlNameId,
    /// When the assertion is valid from (Unix seconds).
    pub not_before: Option<u64>,
    /// When the assertion expires (Unix seconds).
    pub not_on_or_after: Option<u64>,
    /// Attribute statements from the assertion.
    pub attributes: HashMap<String, Vec<String>>,
    /// Whether the assertion's XML signature has been verified.
    pub signature_verified: bool,
}

/// An Identity Provider (IdP) in a SAML 2.0 federation.
pub trait SamlIdp: Send + Sync {
    /// Generate a SAML AuthnRequest for the given SP.
    fn build_authn_request(
        &self,
        sp_entity_id: &str,
        relay_state: Option<&str>,
        binding: SamlBinding,
    ) -> Result<String, IamError>;

    /// Process a SAML AuthnRequest and return an assertion.
    ///
    /// This is called on the IdP side when it receives a request from an SP.
    fn handle_authn_request(
        &self,
        authn_request_xml: &str,
    ) -> Result<SamlAssertion, IamError>;

    /// Issue a signed SAML Response XML string for the given assertion.
    fn issue_response(&self, assertion: &SamlAssertion) -> Result<String, IamError>;
}

/// A Service Provider (SP) in a SAML 2.0 federation.
pub trait SamlSp: Send + Sync {
    /// Parse and verify a SAML Response, returning an authenticated context.
    fn consume_response(&self, response_xml: &str) -> Result<AuthContext, IamError>;

    /// Parse and verify a SAML Assertion XML fragment.
    fn parse_assertion(&self, assertion_xml: &str) -> Result<SamlAssertion, IamError>;

    /// Return the SP metadata XML (entity descriptor) for federation setup.
    fn sp_metadata(&self) -> Result<String, IamError>;

    /// Initiate a Single Logout request.
    fn initiate_slo(
        &self,
        name_id: &SamlNameId,
        session_index: Option<&str>,
    ) -> Result<String, IamError>;
}
