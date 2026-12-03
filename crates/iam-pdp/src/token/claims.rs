//! Claim set types for token payloads.

use std::collections::HashMap;
use crate::identity::Timestamp;

/// A free-form map of claim names to string values.
///
/// Used as the flexible payload of tokens. Standard claims (sub, iss, aud, …)
/// are also available via [`StandardClaims`].
pub type ClaimSet = HashMap<String, String>;

/// The standard JWT / OpenID Connect claims (RFC 7519 Section 4.1).
///
/// All fields are optional to support partial token representations.
#[derive(Debug, Clone, Default)]
pub struct StandardClaims {
    /// Subject — the principal this token is about.
    pub sub: Option<String>,
    /// Issuer — the entity that issued the token.
    pub iss: Option<String>,
    /// Audience — the intended recipient(s) of the token.
    pub aud: Option<Vec<String>>,
    /// Expiration time (Unix seconds).
    pub exp: Option<Timestamp>,
    /// Not-before time (Unix seconds).
    pub nbf: Option<Timestamp>,
    /// Issued-at time (Unix seconds).
    pub iat: Option<Timestamp>,
    /// JWT ID — a unique identifier for this token.
    pub jti: Option<String>,
    /// Authorized party — the OAuth 2.0 client the token was issued to.
    pub azp: Option<String>,
    /// Authentication time (Unix seconds).
    pub auth_time: Option<Timestamp>,
    /// Nonce used to associate a token with a client session.
    pub nonce: Option<String>,
    /// Session identifier.
    pub sid: Option<String>,
}

impl StandardClaims {
    /// Convert standard claims into a [`ClaimSet`] (string map).
    pub fn to_claim_set(&self) -> ClaimSet {
        let mut map = ClaimSet::new();
        if let Some(ref v) = self.sub {
            map.insert("sub".into(), v.clone());
        }
        if let Some(ref v) = self.iss {
            map.insert("iss".into(), v.clone());
        }
        if let Some(exp) = self.exp {
            map.insert("exp".into(), exp.to_string());
        }
        if let Some(iat) = self.iat {
            map.insert("iat".into(), iat.to_string());
        }
        if let Some(nbf) = self.nbf {
            map.insert("nbf".into(), nbf.to_string());
        }
        if let Some(ref v) = self.jti {
            map.insert("jti".into(), v.clone());
        }
        if let Some(ref v) = self.azp {
            map.insert("azp".into(), v.clone());
        }
        if let Some(ref v) = self.sid {
            map.insert("sid".into(), v.clone());
        }
        if let Some(ref v) = self.nonce {
            map.insert("nonce".into(), v.clone());
        }
        if let Some(t) = self.auth_time {
            map.insert("auth_time".into(), t.to_string());
        }
        if let Some(ref aud) = self.aud {
            map.insert("aud".into(), aud.join(","));
        }
        map
    }
}
