//! In-memory token implementations for testing.
//!
//! [`MemoryJwtIssuer`] encodes the payload as base64url(JSON) and appends a
//! fake HMAC-like tag so the token format is `header.payload.fake_sig`. This
//! is completely insecure and is only suitable for unit tests.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::IamError;
use crate::identity::{
    context::{AuthContext, ClaimSet},
    principal::{Principal, PrincipalKind},
    PrincipalId,
};
use crate::token::{
    apikey::{ApiKey, ApiKeyMetadata, ApiKeyStore},
    session::{SessionData, SessionId, SessionStore},
    IssuedToken, TokenIssuer, TokenType, TokenValidator,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Minimal base64url encoding without padding.
fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let combined = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((combined >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((combined >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((combined >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(combined & 0x3F) as usize] as char);
        }
    }
    out
}

/// Minimal base64url decoding (no padding).
fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    fn decode_char(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 1);
    let mut i = 0;
    while i < bytes.len() {
        let remaining = bytes.len() - i;
        if remaining < 2 {
            return None;
        }
        let c0 = decode_char(bytes[i])?;
        let c1 = decode_char(bytes[i + 1])?;
        out.push(((c0 << 2) | (c1 >> 4)) as u8);
        if remaining > 2 {
            let c2 = decode_char(bytes[i + 2])?;
            out.push(((c1 << 4) | (c2 >> 2)) as u8);
            if remaining > 3 {
                let c3 = decode_char(bytes[i + 3])?;
                out.push(((c2 << 6) | c3) as u8);
            }
        }
        i += if remaining >= 4 { 4 } else { remaining };
    }
    Some(out)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn generate_id() -> String {
    // Simple pseudo-unique ID based on timestamp + a counter.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{:x}-{:x}", now_secs(), n)
}

// ---------------------------------------------------------------------------
// MemoryJwtIssuer / MemoryJwtValidator
// ---------------------------------------------------------------------------

/// Serialises a claims map to a JSON-like string (no serde dependency).
fn claims_to_json(claims: &ClaimSet, exp: u64) -> String {
    let mut parts: Vec<String> = claims
        .iter()
        .map(|(k, v)| format!("\"{}\":\"{}\"", k, v))
        .collect();
    parts.push(format!("\"exp\":\"{exp}\""));
    format!("{{{}}}", parts.join(","))
}

/// Parses the minimal JSON produced by `claims_to_json`.
fn json_to_claims(json: &str) -> ClaimSet {
    let mut map = ClaimSet::new();
    let inner = json.trim_start_matches('{').trim_end_matches('}');
    for pair in inner.split(',') {
        let parts: Vec<&str> = pair.splitn(2, ':').collect();
        if parts.len() == 2 {
            let key = parts[0].trim().trim_matches('"').to_owned();
            let val = parts[1].trim().trim_matches('"').to_owned();
            map.insert(key, val);
        }
    }
    map
}

/// An in-memory JWT issuer that produces `header.payload.memory_sig` tokens.
///
/// The "signature" is not cryptographically secure — it is a simple string
/// derived from the secret + payload.
#[derive(Debug)]
pub struct MemoryJwtIssuer {
    secret: String,
    ttl_secs: u64,
    issuer: String,
}

impl MemoryJwtIssuer {
    /// Create a new issuer with the given secret and TTL.
    pub fn new(secret: impl Into<String>, ttl_secs: u64) -> Self {
        Self {
            secret: secret.into(),
            ttl_secs,
            issuer: "memory-issuer".into(),
        }
    }

    fn fake_sig(&self, header: &str, payload: &str) -> String {
        // XOR-fold of bytes — not secure, good enough for test uniqueness.
        let combined = format!("{}.{}.{}", header, payload, self.secret);
        let hash: u64 = combined
            .bytes()
            .fold(0u64, |acc, b| acc.rotate_left(5).wrapping_add(b as u64));
        format!("{hash:016x}")
    }
}

impl Default for MemoryJwtIssuer {
    fn default() -> Self {
        Self::new("memory-secret", 3600)
    }
}

impl TokenIssuer for MemoryJwtIssuer {
    fn issue(&self, context: &AuthContext) -> Result<IssuedToken, IamError> {
        let now = now_secs();
        let exp = now + self.ttl_secs;
        let jti = generate_id();

        let mut claims = context.claims.clone();
        claims.insert("sub".into(), context.principal.id.clone());
        claims.insert("iss".into(), self.issuer.clone());
        claims.insert("iat".into(), now.to_string());
        claims.insert("jti".into(), jti.clone());

        let header_json = r#"{"alg":"HS256","typ":"JWT"}"#;
        let header = b64url_encode(header_json.as_bytes());
        let payload_json = claims_to_json(&claims, exp);
        let payload = b64url_encode(payload_json.as_bytes());
        let sig = self.fake_sig(&header, &payload);

        Ok(IssuedToken {
            raw: format!("{header}.{payload}.{sig}"),
            token_type: TokenType::Jwt,
            expires_at: Some(exp),
            jti: Some(jti),
        })
    }
}

impl TokenValidator for MemoryJwtIssuer {
    fn validate(&self, raw_token: &str) -> Result<AuthContext, IamError> {
        let parts: Vec<&str> = raw_token.splitn(3, '.').collect();
        if parts.len() != 3 {
            return Err(IamError::TokenInvalid("expected 3 parts".into()));
        }
        let (header, payload_b64, sig) = (parts[0], parts[1], parts[2]);

        // Verify signature.
        let expected_sig = self.fake_sig(header, payload_b64);
        if sig != expected_sig {
            return Err(IamError::TokenInvalid("signature mismatch".into()));
        }

        // Decode payload.
        let payload_bytes = b64url_decode(payload_b64)
            .ok_or_else(|| IamError::TokenInvalid("invalid base64url payload".into()))?;
        let payload_str = std::str::from_utf8(&payload_bytes)
            .map_err(|_| IamError::TokenInvalid("payload not UTF-8".into()))?;
        let claims = json_to_claims(payload_str);

        // Check expiry.
        let now = now_secs();
        if let Some(exp_str) = claims.get("exp") {
            let exp: u64 = exp_str
                .parse()
                .map_err(|_| IamError::TokenInvalid("exp not a number".into()))?;
            if now >= exp {
                return Err(IamError::TokenExpired);
            }
        }

        let sub = claims
            .get("sub")
            .cloned()
            .unwrap_or_else(|| "unknown".into());

        let iat: u64 = claims
            .get("iat")
            .and_then(|s| s.parse().ok())
            .unwrap_or(now);

        let exp_opt: Option<u64> = claims.get("exp").and_then(|s| s.parse().ok());

        Ok(AuthContext {
            principal: Principal::new(sub, PrincipalKind::User),
            claims,
            authenticated_at: iat,
            expires_at: exp_opt,
            session_id: None,
            #[cfg(feature = "assurance")]
            assurance: None,
        })
    }
}

// ---------------------------------------------------------------------------
// MemorySessionStore
// ---------------------------------------------------------------------------

/// In-memory session store.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: Mutex<HashMap<String, SessionData>>,
    /// Stored auth contexts keyed by session id.
    contexts: Mutex<HashMap<String, AuthContext>>,
}

impl MemorySessionStore {
    /// Create an empty session store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionStore for MemorySessionStore {
    fn create(&self, principal_id: &PrincipalId, ttl_secs: u64) -> Result<SessionData, IamError> {
        let now = now_secs();
        let id = SessionId::new(generate_id());
        let data = SessionData {
            id: id.clone(),
            principal_id: principal_id.clone(),
            created_at: now,
            expires_at: now + ttl_secs,
            last_accessed_at: now,
            metadata: HashMap::new(),
        };
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| IamError::Internal("sessions lock poisoned".into()))?;
        guard.insert(id.0.clone(), data.clone());
        Ok(data)
    }

    fn get(&self, id: &SessionId) -> Result<SessionData, IamError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| IamError::Internal("sessions lock poisoned".into()))?;
        guard
            .get(&id.0)
            .cloned()
            .ok_or_else(|| IamError::SessionNotFound(id.0.clone()))
    }

    fn refresh(&self, id: &SessionId, ttl_secs: u64) -> Result<SessionData, IamError> {
        let now = now_secs();
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| IamError::Internal("sessions lock poisoned".into()))?;
        let data = guard
            .get_mut(&id.0)
            .ok_or_else(|| IamError::SessionNotFound(id.0.clone()))?;
        data.expires_at = now + ttl_secs;
        data.last_accessed_at = now;
        Ok(data.clone())
    }

    fn revoke(&self, id: &SessionId) -> Result<(), IamError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| IamError::Internal("sessions lock poisoned".into()))?;
        guard.remove(&id.0);
        Ok(())
    }

    fn list_for_principal(&self, principal_id: &PrincipalId) -> Result<Vec<SessionData>, IamError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| IamError::Internal("sessions lock poisoned".into()))?;
        Ok(guard
            .values()
            .filter(|s| &s.principal_id == principal_id)
            .cloned()
            .collect())
    }

    fn revoke_all_for_principal(&self, principal_id: &PrincipalId) -> Result<(), IamError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| IamError::Internal("sessions lock poisoned".into()))?;
        guard.retain(|_, s| &s.principal_id != principal_id);
        Ok(())
    }

    fn to_auth_context(&self, id: &SessionId) -> Result<AuthContext, IamError> {
        let data = self.get(id)?;
        let now = now_secs();
        if now >= data.expires_at {
            return Err(IamError::TokenExpired);
        }
        // Try the stored context first.
        let ctx_guard = self
            .contexts
            .lock()
            .map_err(|_| IamError::Internal("contexts lock poisoned".into()))?;
        if let Some(ctx) = ctx_guard.get(&id.0) {
            return Ok(ctx.clone());
        }
        // Fall back to constructing a minimal context from session data.
        let mut claims = ClaimSet::new();
        claims.insert("sub".into(), data.principal_id.clone());
        claims.insert("sid".into(), id.0.clone());
        Ok(AuthContext {
            principal: Principal::new(data.principal_id.clone(), PrincipalKind::User),
            claims,
            authenticated_at: data.created_at,
            expires_at: Some(data.expires_at),
            session_id: Some(id.0.clone()),
            #[cfg(feature = "assurance")]
            assurance: None,
        })
    }
}

// ---------------------------------------------------------------------------
// MemoryApiKeyStore
// ---------------------------------------------------------------------------

/// In-memory API key store.
#[derive(Debug, Default)]
pub struct MemoryApiKeyStore {
    /// raw key → metadata
    keys: Mutex<HashMap<String, ApiKeyMetadata>>,
}

impl MemoryApiKeyStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ApiKeyStore for MemoryApiKeyStore {
    fn lookup(&self, key: &ApiKey) -> Result<ApiKeyMetadata, IamError> {
        let guard = self
            .keys
            .lock()
            .map_err(|_| IamError::Internal("api_keys lock poisoned".into()))?;
        let meta = guard
            .get(key.as_str())
            .ok_or_else(|| IamError::ApiKeyInvalid(key.as_str().to_owned()))?
            .clone();
        if meta.revoked {
            return Err(IamError::ApiKeyInvalid(format!(
                "revoked: {}",
                key.as_str()
            )));
        }
        Ok(meta)
    }

    fn validate(&self, key: &ApiKey) -> Result<bool, IamError> {
        match self.lookup(key) {
            Ok(meta) => {
                let now = now_secs();
                Ok(!meta.revoked && meta.expires_at.map(|e| now < e).unwrap_or(true))
            }
            Err(IamError::ApiKeyInvalid(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn create(
        &self,
        owner_id: &PrincipalId,
        name: Option<String>,
        scopes: Vec<String>,
        ttl_secs: Option<u64>,
    ) -> Result<ApiKey, IamError> {
        let now = now_secs();
        let raw = format!("ak-{}", generate_id());
        let meta = ApiKeyMetadata {
            id: generate_id(),
            owner_id: owner_id.clone(),
            name,
            scopes,
            created_at: now,
            expires_at: ttl_secs.map(|ttl| now + ttl),
            revoked: false,
        };
        let key = ApiKey::new(raw.clone());
        let mut guard = self
            .keys
            .lock()
            .map_err(|_| IamError::Internal("api_keys lock poisoned".into()))?;
        guard.insert(raw, meta);
        Ok(key)
    }

    fn revoke(&self, key: &ApiKey) -> Result<(), IamError> {
        let mut guard = self
            .keys
            .lock()
            .map_err(|_| IamError::Internal("api_keys lock poisoned".into()))?;
        let meta = guard
            .get_mut(key.as_str())
            .ok_or_else(|| IamError::ApiKeyInvalid(key.as_str().to_owned()))?;
        meta.revoked = true;
        Ok(())
    }

    fn list_for_owner(&self, owner_id: &PrincipalId) -> Result<Vec<ApiKeyMetadata>, IamError> {
        let guard = self
            .keys
            .lock()
            .map_err(|_| IamError::Internal("api_keys lock poisoned".into()))?;
        Ok(guard
            .values()
            .filter(|m| &m.owner_id == owner_id)
            .cloned()
            .collect())
    }
}
