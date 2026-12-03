//! OpenID Connect 1.0 traits (feature = "sso-oidc").

use crate::error::IamError;
use crate::identity::Timestamp;
use super::oauth2::TokenResponse;
use std::collections::HashMap;

/// The claims payload of an OIDC ID token.
#[derive(Debug, Clone)]
pub struct IdToken {
    /// Subject identifier (unique for the issuer).
    pub sub: String,
    /// Issuer URL.
    pub iss: String,
    /// Client ID(s) the token is intended for.
    pub aud: Vec<String>,
    /// Expiration time (Unix seconds).
    pub exp: Timestamp,
    /// Issued-at time (Unix seconds).
    pub iat: Timestamp,
    /// Authentication time (Unix seconds).
    pub auth_time: Option<Timestamp>,
    /// Nonce used to bind the token to a client session.
    pub nonce: Option<String>,
    /// Authentication methods references (e.g. `["pwd", "otp"]`).
    pub amr: Vec<String>,
    /// Authorized party (the client the token was issued to).
    pub azp: Option<String>,
    /// Additional claims not covered by the standard fields.
    pub extra: HashMap<String, String>,
}

/// Claims returned from the UserInfo endpoint.
#[derive(Debug, Clone, Default)]
pub struct UserInfo {
    /// Subject identifier.
    pub sub: String,
    /// Full name.
    pub name: Option<String>,
    /// Given (first) name.
    pub given_name: Option<String>,
    /// Family (last) name.
    pub family_name: Option<String>,
    /// Preferred username.
    pub preferred_username: Option<String>,
    /// Email address.
    pub email: Option<String>,
    /// Whether the email has been verified.
    pub email_verified: Option<bool>,
    /// Phone number.
    pub phone_number: Option<String>,
    /// Profile picture URL.
    pub picture: Option<String>,
    /// Locale (BCP 47 language tag).
    pub locale: Option<String>,
    /// Additional claims.
    pub extra: HashMap<String, String>,
}

/// Claims specific to OIDC that extend the standard OAuth 2.0 flow.
#[derive(Debug, Clone, Default)]
pub struct OidcClaims {
    /// Requested claims for the ID token and UserInfo endpoint.
    pub claims: HashMap<String, Option<bool>>,
}

/// An OpenID Connect provider.
///
/// Covers the Provider Metadata discovery, authorization, token, and UserInfo
/// endpoints defined in the OpenID Connect Core 1.0 specification.
pub trait OidcProvider: Send + Sync {
    /// Fetch and return the provider's discovery document as a raw JSON string.
    ///
    /// The document is served at `{issuer}/.well-known/openid-configuration`.
    fn discover(&self) -> Result<String, IamError>;

    /// Build the authorization redirect URL.
    fn authorize(&self, scope: &str, state: &str, nonce: Option<&str>) -> Result<String, IamError>;

    /// Exchange an authorization code for a token response (including the ID token).
    fn token(&self, code: &str, redirect_uri: &str) -> Result<TokenResponse, IamError>;

    /// Call the UserInfo endpoint using the given access token.
    fn userinfo(&self, access_token: &str) -> Result<UserInfo, IamError>;

    /// Parse and verify an ID token string, returning the claims.
    fn parse_id_token(&self, id_token: &str) -> Result<IdToken, IamError>;
}
