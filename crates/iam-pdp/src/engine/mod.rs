//! The [`IamEngine`] orchestrates the full IAM pipeline.
//!
//! It wires together authenticators, an authorizer, token issuance/validation,
//! and optional audit logging behind a single cohesive API.

use crate::error::IamError;
use crate::identity::{context::AuthContext, credential::Credential};

#[cfg(any(
    feature = "authz-rbac",
    feature = "authz-abac",
    feature = "authz-rebac",
    feature = "authz-pbac"
))]
use crate::authz::{AccessRequest, Authorizer, Decision, RequestContext};

#[cfg(any(
    feature = "token-jwt",
    feature = "token-session",
    feature = "token-apikey",
    feature = "token-paseto",
    feature = "token-cwt",
    feature = "token-macaroon"
))]
use crate::token::{IssuedToken, TokenIssuer, TokenValidator};

#[cfg(feature = "audit")]
use crate::audit::{AuditEvent, AuditEventKind, AuditLogger};

#[cfg(feature = "assurance")]
use crate::assurance::AssuranceRequirement;

use crate::auth::Authenticator;

// -----------------------------------------------------------------
// IamEngine
// -----------------------------------------------------------------

/// The central IAM engine that composes all configured components.
///
/// Build an instance with [`IamEngine::builder()`] and then call
/// [`login`][IamEngine::login], [`authenticate`][IamEngine::authenticate],
/// and [`authorize`][IamEngine::authorize].
pub struct IamEngine {
    /// Ordered list of authenticators; the first one that accepts the credential
    /// is used.
    authenticators: Vec<Box<dyn Authenticator>>,

    /// The policy decision point, if configured.
    #[cfg(any(
        feature = "authz-rbac",
        feature = "authz-abac",
        feature = "authz-rebac",
        feature = "authz-pbac"
    ))]
    authorizer: Option<Box<dyn Authorizer>>,

    /// Token issuer, if configured.
    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    token_issuer: Option<Box<dyn TokenIssuer>>,

    /// Token validator, if configured.
    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    token_validator: Option<Box<dyn TokenValidator>>,

    /// Audit logger, if configured.
    #[cfg(feature = "audit")]
    audit: Option<Box<dyn AuditLogger>>,

    /// Minimum assurance requirement for all logins, if configured.
    #[cfg(feature = "assurance")]
    required_assurance: Option<AssuranceRequirement>,
}

// -----------------------------------------------------------------
// IamEngineBuilder
// -----------------------------------------------------------------

/// Builder for [`IamEngine`].
#[derive(Default)]
pub struct IamEngineBuilder {
    authenticators: Vec<Box<dyn Authenticator>>,

    #[cfg(any(
        feature = "authz-rbac",
        feature = "authz-abac",
        feature = "authz-rebac",
        feature = "authz-pbac"
    ))]
    authorizer: Option<Box<dyn Authorizer>>,

    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    token_issuer: Option<Box<dyn TokenIssuer>>,

    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    token_validator: Option<Box<dyn TokenValidator>>,

    #[cfg(feature = "audit")]
    audit: Option<Box<dyn AuditLogger>>,

    #[cfg(feature = "assurance")]
    required_assurance: Option<AssuranceRequirement>,
}

impl IamEngineBuilder {
    /// Add an authenticator to the chain.
    pub fn authenticator(mut self, a: impl Authenticator + 'static) -> Self {
        self.authenticators.push(Box::new(a));
        self
    }

    /// Set the authorizer (policy decision point).
    #[cfg(any(
        feature = "authz-rbac",
        feature = "authz-abac",
        feature = "authz-rebac",
        feature = "authz-pbac"
    ))]
    pub fn authorizer(mut self, a: impl Authorizer + 'static) -> Self {
        self.authorizer = Some(Box::new(a));
        self
    }

    /// Set the token issuer.
    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    pub fn token_issuer(mut self, i: impl TokenIssuer + 'static) -> Self {
        self.token_issuer = Some(Box::new(i));
        self
    }

    /// Set the token validator.
    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    pub fn token_validator(mut self, v: impl TokenValidator + 'static) -> Self {
        self.token_validator = Some(Box::new(v));
        self
    }

    /// Set the audit logger.
    #[cfg(feature = "audit")]
    pub fn audit(mut self, l: impl AuditLogger + 'static) -> Self {
        self.audit = Some(Box::new(l));
        self
    }

    /// Require that every authenticated session meets this assurance level.
    #[cfg(feature = "assurance")]
    pub fn require_assurance(mut self, r: AssuranceRequirement) -> Self {
        self.required_assurance = Some(r);
        self
    }

    /// Finalise the builder and return an [`IamEngine`].
    pub fn build(self) -> IamEngine {
        IamEngine {
            authenticators: self.authenticators,
            #[cfg(any(
                feature = "authz-rbac",
                feature = "authz-abac",
                feature = "authz-rebac",
                feature = "authz-pbac"
            ))]
            authorizer: self.authorizer,
            #[cfg(any(
                feature = "token-jwt",
                feature = "token-session",
                feature = "token-apikey",
                feature = "token-paseto",
                feature = "token-cwt",
                feature = "token-macaroon"
            ))]
            token_issuer: self.token_issuer,
            #[cfg(any(
                feature = "token-jwt",
                feature = "token-session",
                feature = "token-apikey",
                feature = "token-paseto",
                feature = "token-cwt",
                feature = "token-macaroon"
            ))]
            token_validator: self.token_validator,
            #[cfg(feature = "audit")]
            audit: self.audit,
            #[cfg(feature = "assurance")]
            required_assurance: self.required_assurance,
        }
    }
}

// -----------------------------------------------------------------
// IamEngine methods
// -----------------------------------------------------------------

impl IamEngine {
    /// Create a new builder.
    pub fn builder() -> IamEngineBuilder {
        IamEngineBuilder::default()
    }

    /// Emit an audit event if a logger is configured.
    #[cfg(feature = "audit")]
    fn audit(&self, event: AuditEvent) {
        if let Some(logger) = &self.audit {
            logger.log(event);
        }
    }

    /// Authenticate a credential and, if a token issuer is configured, issue a token.
    ///
    /// Pipeline:
    /// 1. Find the first authenticator that accepts the credential.
    /// 2. Call `authenticate` to get an [`AuthContext`].
    /// 3. If `assurance` feature is enabled, verify the assurance level.
    /// 4. If a token issuer is configured, issue a token.
    /// 5. Emit audit events at each step.
    ///
    /// Returns [`IamError::NotConfigured`] if no authenticator accepts the credential.
    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    pub fn login(&self, credential: Credential) -> Result<IssuedToken, IamError> {
        #[cfg(feature = "audit")]
        self.audit(AuditEvent::new(AuditEventKind::LoginAttempt, 0));

        let ctx = self.authenticate_credential(&credential)?;

        let issuer = self.token_issuer.as_ref().ok_or_else(|| {
            IamError::NotConfigured("no token issuer configured".into())
        })?;

        let token = issuer.issue(&ctx)?;

        #[cfg(feature = "audit")]
        {
            let mut event = AuditEvent::new(AuditEventKind::LoginSuccess, 0);
            event.principal_id = Some(ctx.principal.id.clone());
            self.audit(event);

            let mut tok_event = AuditEvent::new(AuditEventKind::TokenIssued, 0);
            tok_event.principal_id = Some(ctx.principal.id.clone());
            self.audit(tok_event);
        }

        Ok(token)
    }

    /// Validate a raw token string and return the embedded [`AuthContext`].
    ///
    /// Returns [`IamError::NotConfigured`] if no token validator is configured.
    #[cfg(any(
        feature = "token-jwt",
        feature = "token-session",
        feature = "token-apikey",
        feature = "token-paseto",
        feature = "token-cwt",
        feature = "token-macaroon"
    ))]
    pub fn authenticate(&self, raw_token: &str) -> Result<AuthContext, IamError> {
        let validator = self.token_validator.as_ref().ok_or_else(|| {
            IamError::NotConfigured("no token validator configured".into())
        })?;

        let ctx = validator.validate(raw_token)?;

        #[cfg(feature = "audit")]
        {
            let mut event = AuditEvent::new(AuditEventKind::TokenValidated, 0);
            event.principal_id = Some(ctx.principal.id.clone());
            self.audit(event);
        }

        Ok(ctx)
    }

    /// Authenticate a credential directly (without issuing a token).
    fn authenticate_credential(&self, credential: &Credential) -> Result<AuthContext, IamError> {
        for authenticator in &self.authenticators {
            if authenticator.accepts(credential) {
                let ctx = authenticator.authenticate(credential).map_err(|e| {
                    #[cfg(feature = "audit")]
                    {
                        let mut event = AuditEvent::new(AuditEventKind::LoginFailure, 0);
                        event.metadata.insert("error".into(), e.to_string());
                        self.audit(event);
                    }
                    e
                })?;

                // Assurance check.
                #[cfg(feature = "assurance")]
                if let Some(req) = &self.required_assurance {
                    if let Some(level) = &ctx.assurance {
                        if !req.is_satisfied_by(level) {
                            return Err(IamError::InsufficientAssurance {
                                required: format!("IAL{:?} AAL{:?}", req.min_ial, req.min_aal),
                                actual: format!("IAL{:?} AAL{:?}", level.ial, level.aal),
                            });
                        }
                    } else {
                        return Err(IamError::InsufficientAssurance {
                            required: format!("IAL{:?} AAL{:?}", req.min_ial, req.min_aal),
                            actual: "none".into(),
                        });
                    }
                }

                return Ok(ctx);
            }
        }

        Err(IamError::NotConfigured(
            "no authenticator accepts this credential type".into(),
        ))
    }

    /// Evaluate an authorization request for the given principal.
    #[cfg(any(
        feature = "authz-rbac",
        feature = "authz-abac",
        feature = "authz-rebac",
        feature = "authz-pbac"
    ))]
    pub fn authorize(
        &self,
        ctx: &AuthContext,
        resource: &str,
        action: &str,
    ) -> Decision {
        use std::time::{SystemTime, UNIX_EPOCH};

        let authorizer = match &self.authorizer {
            Some(a) => a,
            None => return Decision::deny_with_reason("no authorizer configured"),
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let request = AccessRequest {
            subject: ctx.principal.clone(),
            resource: resource.to_owned(),
            action: action.to_owned(),
            context: RequestContext::at(now),
        };

        let decision = authorizer.authorize(&request);

        #[cfg(feature = "audit")]
        {
            let kind = if decision.is_allowed() {
                AuditEventKind::AuthorizationAllowed
            } else {
                AuditEventKind::AuthorizationDenied
            };
            let mut event = AuditEvent::new(kind, now);
            event.principal_id = Some(ctx.principal.id.clone());
            event.resource = Some(resource.to_owned());
            event.action = Some(action.to_owned());
            self.audit(event);
        }

        decision
    }

    /// Shorthand: authorize and return a plain bool.
    ///
    /// Returns `false` when no authorizer is configured.
    #[cfg(any(
        feature = "authz-rbac",
        feature = "authz-abac",
        feature = "authz-rebac",
        feature = "authz-pbac"
    ))]
    pub fn check(&self, ctx: &AuthContext, permission: &str) -> bool {
        // Split `"resource:action"` or use the whole string as the action.
        let (resource, action) = permission
            .split_once(':')
            .unwrap_or(("*", permission));
        self.authorize(ctx, resource, action).is_allowed()
    }
}
