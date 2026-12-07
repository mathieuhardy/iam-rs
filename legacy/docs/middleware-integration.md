# Web Middleware Integration

## What is it?

A web middleware is a component that sits in the HTTP request processing chain, before requests
reach the business handler. In the IAM context, the middleware acts as the **PEP (Policy Enforcement
Point)**: it extracts the credential, calls `iam-pdp` (the PDP), and enforces the authorization
decision.

This separation is fundamental: the middleware makes no security decision itself, it delegates
entirely to `iam-pdp`.

## How it works

### PEP vs PDP: separation of responsibilities

```
HTTP Request
     │
     ▼
┌─────────────────────────────────┐
│          PEP (Middleware)       │
│                                 │
│  ① Extract the credential       │
│    (Authorization header,       │
│     cookie, client cert, ...)   │
│                                 │
│  ② Call IamEngine               │  ──────────►  iam_pdp::IamEngine
│     .authenticate()             │                     (PDP)
│     .authorize()                │  ◄──────────  Effect::Allow/Deny
│                                 │
│  ③ Apply the decision           │
│    Allow  → next handler        │
│    Deny   → 401/403             │
│    Insufficient assurance       │
│           → 401 + challenge     │
└─────────────────────────────────┘
```

The PEP is **stateless**: all decision logic resides in `iam-pdp`. The middleware only carries data
and mechanically applies the result.

### Dependency injection with `Arc<IamEngine>`

`IamEngine` is initialized once at startup, then shared among all server workers via `Arc`. This is
the standard pattern in async Rust:

```rust
use std::sync::Arc;
use iam_pdp::IamEngine;

// At application startup
let engine = Arc::new(
    IamEngine::builder()
        .token_validator(jwt_validator)   // your TokenValidator
        .authorizer(rbac_authorizer)      // your Authorizer, backed by iam-pip stores
        .build()
);
// engine is cloneable at zero cost (Arc::clone just increments the counter)
```

## What is it used for?

- Protect HTTP routes without duplicating security logic in every handler
- Centralize credential extraction (Bearer token, cookie, API key, mTLS)
- Propagate the authentication context (`AuthContext`) to handlers via request extensions
- Convert IAM errors into appropriate HTTP codes

## Axum integration example

Axum uses Tower's layer system. The IAM middleware integrates as a `FromRequestParts` extractor or
as a `Layer`.

### Authentication extractor

```rust
use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
};
use iam_pdp::prelude::*;
use std::sync::Arc;

// Extension injected into the Router
#[derive(Clone)]
pub struct IamState {
    pub engine: Arc<IamEngine>,
}

// Extractor that automatically authenticates every request
pub struct Authenticated(pub AuthContext);

#[async_trait]
impl FromRequestParts<IamState> for Authenticated {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &IamState,
    ) -> Result<Self, Self::Rejection> {
        // Extract the Bearer token from the Authorization header
        let token = extract_bearer_token(parts)?;

        // Delegate to iam-pdp
        let ctx = state.engine
            .authenticate(token)
            .map_err(AuthError)?;

        Ok(Authenticated(ctx))
    }
}

fn extract_bearer_token(parts: &Parts) -> Result<&str, AuthError> {
    let invalid = |msg: &str| AuthError(IamError::InvalidCredential(msg.into()));

    parts
        .headers
        .get("Authorization")
        .ok_or_else(|| invalid("missing Authorization header"))?
        .to_str()
        .map_err(|_| invalid("malformed Authorization header"))?
        .strip_prefix("Bearer ")
        .ok_or_else(|| invalid("expected a Bearer token"))
}
```

### Axum Router with IAM middleware

```rust
use axum::{Router, routing::get, Extension};
use iam_pdp::authz::Effect;

async fn get_document(
    Authenticated(ctx): Authenticated,          // automatic authentication
    Extension(engine): Extension<Arc<IamEngine>>,
    Path(doc_id): Path<String>,
) -> Result<Json<Document>, AuthError> {
    let resource = format!("documents/{doc_id}");
    let action = "read";

    // Authorization
    match engine.authorize(&ctx, &resource, action).effect {
        Effect::Allow => {
            let doc = fetch_document(&doc_id).await?;
            Ok(Json(doc))
        }
        Effect::Deny => Err(AuthError(IamError::Unauthorized {
            resource,
            action: action.into(),
        })),
    }
}

pub fn router(state: IamState) -> Router {
    Router::new()
        .route("/documents/:id", get(get_document))
        .with_state(state)
        .layer(Extension(state.engine.clone()))
}
```

## Actix-web example

Actix-web uses `Service` middleware or extractors. The pattern is similar.

```rust
use actix_web::{
    dev::{ServiceRequest, ServiceResponse, Service, Transform},
    web::Data,
    HttpMessage, Error, HttpResponse,
};
use iam_pdp::IamEngine;
use std::sync::Arc;

// Actix middleware
pub struct IamMiddlewareFactory;

impl<S, B> Transform<S, ServiceRequest> for IamMiddlewareFactory
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = IamMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(IamMiddleware { service }))
    }
}

pub struct IamMiddleware<S> { service: S }

impl<S, B> Service<ServiceRequest> for IamMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let engine = req
            .app_data::<Data<Arc<IamEngine>>>()
            .expect("IamEngine not configured")
            .clone();

        let token = extract_bearer_token_actix(&req);
        let fut = self.service.call(req);

        Box::pin(async move {
            match token {
                Ok(token) => {
                    let ctx = engine.authenticate(&token)
                        .map_err(|e| actix_web::error::ErrorUnauthorized(e.to_string()))?;
                    // Inject the context into the request extensions
                    req.extensions_mut().insert(ctx);
                    fut.await
                }
                Err(_) => {
                    Ok(req.into_response(
                        HttpResponse::Unauthorized().finish().map_into_right_body()
                    ))
                }
            }
        })
    }
}

// In main()
HttpServer::new(move || {
    App::new()
        .app_data(Data::new(engine.clone()))
        .wrap(IamMiddlewareFactory)
        .service(
            web::scope("/api")
                .route("/documents/{id}", web::get().to(get_document_handler))
        )
})
```

## Error handling: IamError → HTTP status

The conversion of IAM errors into HTTP codes must be consistent and must never reveal internal
information.

```rust
use iam_pdp::IamError;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

pub struct AuthError(IamError);

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, message) = match self.0 {
            // Missing, malformed or rejected credential
            IamError::InvalidCredential(_) | IamError::AuthenticationFailed(_) => {
                (StatusCode::UNAUTHORIZED, "Invalid credentials")
            }

            // Expired token: the client must refresh
            IamError::TokenExpired => (StatusCode::UNAUTHORIZED, "Token expired"),

            // Authenticated but not authorized
            IamError::Unauthorized { .. } => (StatusCode::FORBIDDEN, "Access denied"),

            // Step-up required: the user must re-authenticate with stronger authentication
            IamError::InsufficientAssurance { .. } | IamError::MfaRequired => {
                (StatusCode::UNAUTHORIZED, "Step-up authentication required")
            }

            // Internal errors: do not expose details
            IamError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error"),

            _ => (StatusCode::INTERNAL_SERVER_ERROR, "Unexpected error"),
        };

        (status, message).into_response()
    }
}
```

**Golden rule**: never return `401` vs `403` in a way that reveals whether an account exists. For
sensitive endpoints (login, user search), systematically return the same code regardless of the
reason for the refusal.

## Key terms

- **PEP (Policy Enforcement Point)**: the middleware that enforces decisions. Does not decide,
  enforces.
- **Layer / Middleware**: component that sits in the request processing pipeline.
- **Extractor**: in Axum, a type that implements `FromRequestParts` to extract data from the
  request.
- **Extension**: mechanism for sharing state in the request pipeline (via `TypeMap`).
- **Step-up authentication**: asking the user to re-authenticate with a higher assurance level.

## In iam-pdp

```rust
use iam_pdp::prelude::*;

// Credential: enum covering the credentials accepted by login()
let cred = Credential::Password { username: "alice".into(), password: "hunter2".into() };
let cred = Credential::Otp { username: "alice".into(), code: "123456".into() };
let cred = Credential::ApiKey("ak_live_xxxxxxxxxxx".to_string());
let cred = Credential::Certificate(der_bytes);
let cred = Credential::BearerToken("eyJhbGc...".to_string());

// IssuedToken: result of login()
let token: IssuedToken = engine.login(cred)?;

// AuthContext: result of authenticate(), passed to authorize()
let ctx: AuthContext = engine.authenticate(&token.raw)?;
println!("Subject: {}", ctx.principal.id);
println!("AAL: {:?}", ctx.assurance.as_ref().map(|level| level.aal));

// Decision: result of authorization
let decision: Decision = engine.authorize(&ctx, "documents/report.pdf", "read");
```

## References

- [Tower — composable middleware for Rust](https://docs.rs/tower/latest/tower/)
- [Axum — Extractors](https://docs.rs/axum/latest/axum/extract/index.html)
- [Actix-web — Middleware](https://actix.rs/docs/middleware/)
- [OWASP — REST Security Cheat
  Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
