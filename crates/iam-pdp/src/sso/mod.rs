//! Single Sign-On and federation traits.

#[cfg(feature = "sso-oauth2")]
pub mod oauth2;

#[cfg(feature = "sso-oidc")]
pub mod oidc;

#[cfg(feature = "sso-saml")]
pub mod saml;

#[cfg(feature = "sso-authzen")]
pub mod authzen;
