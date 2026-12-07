//! OAuth 2.0 (RFC 6749) + PKCE (RFC 7636) traits (feature = "sso-oauth2").

use crate::error::IamError;
use crate::identity::Timestamp;

/// Which OAuth 2.0 grant type is being used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuth2Flow {
    /// Authorization Code — used for user-facing web applications.
    AuthorizationCode,
    /// Client Credentials — machine-to-machine, no user involved.
    ClientCredentials,
    /// Device Authorization — for input-constrained devices (RFC 8628).
    DeviceCode,
    /// Refresh Token — exchange a refresh token for new access token.
    RefreshToken,
}

/// PKCE challenge parameters (RFC 7636).
#[derive(Debug, Clone)]
pub struct PkceChallenge {
    /// The base64url-encoded code challenge.
    pub challenge: String,
    /// The method used (`"S256"` or `"plain"`).
    pub method: String,
    /// The original verifier (kept client-side, never sent in the first request).
    pub verifier: String,
}

impl PkceChallenge {
    /// Generate a new S256 PKCE pair.
    ///
    /// The verifier is a random 32-byte value; the challenge is SHA-256(verifier)
    /// base64url-encoded.
    pub fn new_s256(verifier: String, challenge: String) -> Self {
        Self {
            verifier,
            challenge,
            method: "S256".into(),
        }
    }
}

/// An authorization request sent to the authorization endpoint.
#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    /// OAuth 2.0 client identifier.
    pub client_id: String,
    /// URI to redirect to after the user grants or denies access.
    pub redirect_uri: String,
    /// Space-separated list of requested scopes.
    pub scope: String,
    /// Opaque value to prevent CSRF attacks.
    pub state: String,
    /// PKCE challenge, if used.
    pub pkce: Option<PkceChallenge>,
    /// The grant flow being used.
    pub flow: OAuth2Flow,
}

/// A successful token response from the token endpoint.
#[derive(Debug, Clone)]
pub struct TokenResponse {
    /// The access token.
    pub access_token: String,
    /// Token type (always `"Bearer"` for OAuth 2.0 / OIDC).
    pub token_type: String,
    /// Lifetime of the access token in seconds.
    pub expires_in: Option<u64>,
    /// Refresh token, if issued.
    pub refresh_token: Option<String>,
    /// Scopes actually granted (may differ from requested).
    pub scope: Option<String>,
    /// ID token (OIDC only).
    pub id_token: Option<String>,
    /// When the access token was issued (Unix seconds).
    pub issued_at: Timestamp,
}

/// An OAuth 2.0 client capable of performing authorization flows.
pub trait OAuth2Client: Send + Sync {
    /// Build an authorization URL for the user to visit.
    fn build_authorization_url(&self, request: &AuthorizationRequest) -> Result<String, IamError>;

    /// Exchange an authorization code for tokens.
    fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        pkce_verifier: Option<&str>,
    ) -> Result<TokenResponse, IamError>;

    /// Obtain tokens using client credentials (no user interaction).
    fn client_credentials(&self, scope: &str) -> Result<TokenResponse, IamError>;

    /// Exchange a refresh token for a new access token.
    fn refresh(&self, refresh_token: &str) -> Result<TokenResponse, IamError>;

    /// Revoke a token (access or refresh).
    fn revoke(&self, token: &str) -> Result<(), IamError>;

    /// Introspect a token and return its metadata as key-value pairs.
    fn introspect(
        &self,
        token: &str,
    ) -> Result<std::collections::HashMap<String, String>, IamError>;
}
