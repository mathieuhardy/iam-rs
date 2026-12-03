# HTTP sessions and cookies

## What is it?

HTTP is a **stateless** protocol: each request is independent. **Sessions** make it possible to maintain state across successive requests from the same user. The most common mechanism is the **session cookie**: the server generates a session identifier, stores it associated with the user's state, and sends the identifier to the browser via a cookie.

Cookies are key=value pairs stored by the browser and automatically sent in HTTP requests to the matching domain.

## How it works

### Session flow

```
Browser                                 Server
    │                                      │
    │  POST /login (username, password)    │
    │ ────────────────────────────────────►│
    │                                      │  1. Authenticate the user
    │                                      │  2. Create a session:
    │                                      │     session_id = random(128 bits)
    │                                      │     store("sessions:" + session_id,
    │                                      │       {user_id, roles, exp}, TTL=30min)
    │  Set-Cookie: session=abc123;         │
    │  Secure; HttpOnly; SameSite=Lax      │
    │ ◄────────────────────────────────────│
    │                                      │
    │  GET /dashboard                      │
    │  Cookie: session=abc123             │
    │ ────────────────────────────────────►│
    │                                      │  3. Read the session from the store
    │                                      │  4. Check it has not expired
    │                                      │  5. Rebuild the user context
    │  200 OK + dashboard data             │
    │ ◄────────────────────────────────────│
```

### Server-side vs client-side sessions

**Server-side** (classic sessions):
- The session identifier is opaque (UUID or random token).
- Session data is stored server-side (memory, Redis, DB).
- **Immediate revocation** is possible: deleting the session from the store is enough.
- **Scalability**: requires a store shared between instances (Redis).

**Client-side** (signed/encrypted cookies):
- All the data is in the cookie (similar to a JWT).
- No server store needed.
- **Difficult revocation**: impossible without a blocklist or a key change.
- **Limited size**: cookies are limited to ~4 KB.

### Cookie attributes

```
Set-Cookie: session=abc123; 
            Secure;              ← HTTPS only
            HttpOnly;            ← inaccessible from JavaScript
            SameSite=Lax;        ← CSRF protection
            Domain=example.com;  ← subdomains included
            Path=/;              ← all routes
            Max-Age=1800;        ← expires in 30 minutes
```

| Attribute       | Effect                                                          |
|-----------------|-----------------------------------------------------------------|
| `Secure`        | Cookie sent only over HTTPS. Mandatory in production.          |
| `HttpOnly`      | JavaScript cannot read the cookie. Protects against XSS.      |
| `SameSite=Lax`  | Cookie sent for top-level navigations, not cross-site AJAX requests. |
| `SameSite=Strict`| Cookie never sent in cross-site requests.                    |
| `SameSite=None` | Sent in all contexts. Requires `Secure`.                      |
| `Domain`        | If absent, cookie is limited to the exact domain.             |
| `Max-Age`       | Duration in seconds before expiration. `Expires` is the alternative (less precise). |

### SameSite and CSRF protection

**CSRF (Cross-Site Request Forgery)**: a malicious site causes a request to another site to be made using the victim's cookies.

```
1. Alice is logged in to bank.com (valid session cookie)
2. Alice visits evil.com
3. evil.com does:
   <form action="https://bank.com/transfer" method="POST">
     <input name="to" value="attacker">
     <input name="amount" value="1000">
   </form>
   <script>document.forms[0].submit();</script>
4. The browser sends POST bank.com/transfer with Alice's cookie!
```

With `SameSite=Lax`: the cross-site form submission does not send the cookie → the attack fails.

## What is it used for?

- **Web applications** with a browser: the natural mechanism to maintain a user session.
- **Forms and navigation**: cookies are sent automatically, no JavaScript code needed to manage tokens.
- **Multi-domain with CORS**: can be complex (SameSite=None required).

## Key terms

- **Session ID**: opaque, random session identifier. Must not contain any information.
- **Session store**: server-side storage of session data (Redis, Memcached, DB).
- **Session fixation**: attack where the attacker fixes the session ID before login. Mitigated by regenerating the ID after login.
- **Session hijacking**: theft of the session cookie (via XSS, insecure network). `HttpOnly` and `Secure` mitigate it.
- **Signed cookie**: cookie whose integrity is verified by HMAC. The user can read the content but not modify it.
- **Encrypted cookie**: cookie whose content is encrypted. The user can neither read nor modify it.
- **Rolling session**: the expiration time is extended on each active request.
- **Absolute session timeout**: the session expires after a fixed duration no matter what.

## Signed vs encrypted cookies

**Signed cookies** (e.g. tower-cookies with HMAC-SHA256):
```
Set-Cookie: session=eyJ1c2VyX2lkIjoxMjN9.HMAC_SHA256(payload, secret)

The content (user_id=123) is readable in base64.
The signature guarantees that the content has not been modified.
```

**Encrypted cookies** (e.g. AES-GCM):
```
Set-Cookie: session=AES_GCM(payload, key, nonce).nonce.tag

The content is unreadable. Necessary if the data is sensitive.
Always sign in addition to encrypting (authenticated encryption).
```

## Redis for distributed sessions

In a multi-instance deployment, the session store must be shared. Redis is the standard choice (outside the scope of `iam-pdp`):

```
Instance 1   Instance 2   Instance 3
    │              │              │
    └──────────────┼──────────────┘
                   │
              Redis Cluster
              ┌───────────────────────┐
              │ sessions:abc123 → {   │
              │   user_id: 123,       │
              │   roles: ["admin"],   │
              │   exp: 1700000000     │
              │ }  TTL: 1800s         │
              └───────────────────────┘
```

## In iam-pdp

```rust
use iam_pdp::tokens::session::{SessionStore, SessionConfig, SessionData};
use iam_pdp::Credential;

// Session configuration
let session_config = SessionConfig {
    // Absolute lifetime
    absolute_timeout: Duration::from_secs(8 * 3600),  // 8h
    // Inactivity timeout (rolling)
    idle_timeout: Duration::from_secs(1800),           // 30min
    // Regenerate the ID after login (session fixation protection)
    regenerate_on_auth: true,
    cookie: CookieConfig {
        name: "iam_session".to_string(),
        secure: true,
        http_only: true,
        same_site: SameSite::Lax,
        path: "/".to_string(),
    },
};

// Authentication with a session cookie
let credential = Credential::SessionCookie("abc123xyz".to_string());
let ctx = engine.authenticate(credential).await?;

// Creating a new session after successful authentication
let session_id = engine
    .session_store()
    .create_session(SessionData {
        user_id: ctx.subject().clone(),
        assurance_level: ctx.assurance_level(),
        created_at: Utc::now(),
        last_seen: Utc::now(),
    })
    .await?;

// Revoke a session
engine.session_store().revoke_session(&session_id).await?;
// Revoke all of a user's sessions
engine.session_store().revoke_all_user_sessions(user_id).await?;
```

## References

- [RFC 6265 — HTTP State Management Mechanism (Cookies)](https://www.rfc-editor.org/rfc/rfc6265)
- [Same-Site Cookies — MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite)
- [OWASP — Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP — CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
