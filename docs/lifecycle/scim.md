# SCIM 2.0: System for Cross-domain Identity Management

## What is it?

**SCIM 2.0** (System for Cross-domain Identity Management, RFC 7643/7644) is an IETF standard defining a common protocol and schema for automating the **provisioning** and **deprovisioning** of identities between systems. It allows an Identity Provider (Okta, Azure AD, Google Workspace) to automatically create, update, and deactivate accounts in third-party applications (Salesforce, GitHub, Slack, etc.).

Before SCIM, each application had its own proprietary API for managing accounts. The administrator had to create accounts manually in each application, which was error-prone and slow (account access at D+2, forgotten deactivation...). SCIM standardizes this exchange.

**SCIM 2.0 was published in 2015** and is now supported by all major IdPs (Okta, Azure AD, Google, PingIdentity) and by most enterprise SaaS applications.

## How it works

### SCIM architecture

```
Identity Provider (IdP)              Service Provider (SP)
(Okta, Azure AD, etc.)               (your application, Slack, etc.)
         │                                        │
         │  SCIM Client                           │  SCIM Server
         │  (makes requests)                      │  (responds to requests)
         │                                        │
         │  POST /Users                           │  Creates the user
         │ ──────────────────────────────────────►│
         │  200 OK + User resource                │
         │ ◄──────────────────────────────────────│
         │                                        │
         │  PATCH /Users/{id}                     │
         │  { "op": "replace", "value":           │
         │    {"active": false} }                 │
         │ ──────────────────────────────────────►│  Deactivates the account
         │  200 OK                                │
         │ ◄──────────────────────────────────────│
```

### SCIM resources

SCIM defines standard resource types:

**User**: represents a user (employee, customer, etc.).

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "id": "2819c223-7f76-453a-919d-413861904646",
  "externalId": "701984",
  "userName": "bjensen@example.com",
  "name": {
    "formatted": "Babs Jensen",
    "familyName": "Jensen",
    "givenName": "Babs",
    "middleName": "Jane"
  },
  "displayName": "Babs Jensen",
  "emails": [
    { "value": "bjensen@example.com", "type": "work", "primary": true }
  ],
  "phoneNumbers": [
    { "value": "+33 6 12 34 56 78", "type": "mobile" }
  ],
  "active": true,
  "locale": "fr-FR",
  "timezone": "Europe/Paris",
  "meta": {
    "resourceType": "User",
    "created": "2024-01-01T00:00:00Z",
    "lastModified": "2024-06-15T10:30:00Z",
    "location": "https://api.example.com/scim/v2/Users/2819c223",
    "version": "W/\"3694e05e9dff591\""
  }
}
```

**EnterpriseUser extension** (common enterprise attributes):

```json
{
  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
    "employeeNumber": "EMP-12345",
    "costCenter": "4130",
    "organization": "Engineering",
    "division": "Platform",
    "department": "IAM",
    "manager": {
      "$ref": "https://api.example.com/scim/v2/Users/manager-id",
      "value": "manager-id",
      "displayName": "John Smith"
    }
  }
}
```

**Group**: represents a group of users.

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
  "id": "e9e30dba-f08f-4109-8486-d5c6a331660a",
  "displayName": "Engineering",
  "members": [
    {
      "value": "2819c223-7f76-453a-919d-413861904646",
      "display": "Babs Jensen",
      "$ref": "https://api.example.com/scim/v2/Users/2819c223"
    }
  ]
}
```

### SCIM operations

**GET**: read a resource or list.

```http
GET /scim/v2/Users/2819c223 HTTP/1.1
Authorization: Bearer <token>

GET /scim/v2/Users?filter=userName+eq+"bjensen@example.com"
GET /scim/v2/Users?startIndex=1&count=100
GET /scim/v2/Users?attributes=userName,emails,active
```

**POST**: create a resource.

```http
POST /scim/v2/Users HTTP/1.1
Content-Type: application/scim+json

{ "schemas": [...], "userName": "newuser@example.com", "active": true, ... }
```

**PUT**: completely replace a resource.

```http
PUT /scim/v2/Users/2819c223 HTTP/1.1
{ ... complete resource ... }
```

**PATCH**: partially modify a resource (the most common).

```http
PATCH /scim/v2/Users/2819c223 HTTP/1.1
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    { "op": "replace", "path": "active", "value": false },
    { "op": "add", "path": "emails", "value": [{"value": "new@example.com", "type": "work"}] },
    { "op": "remove", "path": "phoneNumbers[type eq \"mobile\"]" }
  ]
}
```

**DELETE**: delete a resource.

```http
DELETE /scim/v2/Users/2819c223 HTTP/1.1
→ 204 No Content
```

### SCIM filtering

SCIM defines a compact filtering language:

```
filter=userName eq "bjensen"
filter=active eq true
filter=emails.type eq "work" and emails.primary eq true
filter=meta.lastModified gt "2024-01-01T00:00:00Z"
filter=not (active eq false)
filter=userName sw "b"    ← starts with
filter=displayName co "Babs"  ← contains
```

### Bulk Operations

SCIM supports bulk operations (RFC 7644) for efficiency:

```json
POST /scim/v2/Bulk
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
  "failOnErrors": 1,
  "Operations": [
    { "method": "POST", "path": "/Users", "bulkId": "user1", "data": { ... } },
    { "method": "PATCH", "path": "/Groups/e9e30dba", "data": {
        "Operations": [{ "op": "add", "path": "members", 
                         "value": [{"$ref": "bulkId:user1"}] }]
    }}
  ]
}
```

## What is it used for?

- **Automatic provisioning (Joiner)**: when an employee joins the company, the IdP (Okta) automatically creates their account in all applications.
- **Update synchronization (Mover)**: department change → update in all applications.
- **Deprovisioning (Leaver)**: when an employee leaves, immediate deactivation in all applications. Reduces the risk of orphaned accounts.
- **Group synchronization**: AD/LDAP groups are synchronized into SaaS applications.

## Key terms

- **Provisioning**: automatic creation of accounts in applications.
- **Deprovisioning**: deactivation or deletion of accounts.
- **Joiner/Mover/Leaver**: the three events of an employee's lifecycle.
- **SCIM Server**: the application that exposes the SCIM API (your app).
- **SCIM Client**: the IdP that calls the SCIM API (Okta, Azure AD).
- **externalId**: identifier of the user in the source system (IdP).
- **ETag / version**: concurrency control mechanism (optimistic locking).

## Difference from LDAP and Active Directory Sync

| Criterion        | LDAP                     | AD Sync               | SCIM 2.0              |
|------------------|--------------------------|----------------------|-----------------------|
| Protocol         | Proprietary TCP          | LDAP over TLS        | HTTP/JSON REST        |
| Standard         | RFC 4511                 | Proprietary MS        | RFC 7643/7644         |
| SaaS friendly    | No (non-standard port)   | No (AD dependent)     | Yes (standard HTTPS)  |
| Filtering        | LDAP filter              | LDAP filter          | SCIM filter           |
| Webhooks/Push    | No                       | No                   | No (pull only)        |
| Modernity        | Dated                    | Dated                | Current standard      |

## In iam-pdp

```rust
use iam_pdp::lifecycle::scim::{
    ScimServer, ScimConfig, ScimUser, ScimGroup, PatchOp, Filter,
};

// Implement the SCIM server in iam-pdp
let scim_server = ScimServer::builder()
    .user_store(Arc::new(pg_user_store))
    .group_store(Arc::new(pg_group_store))
    // SCIM client authentication (Okta, Azure AD)
    .bearer_token_auth("scim-bearer-token-okta")
    // Max page size
    .max_page_size(100)
    // Exposed attributes (can be restricted for privacy)
    .exposed_attributes(ScimAttributes::all())
    .build()?;

// Axum handlers for SCIM
Router::new()
    .route("/scim/v2/Users", get(scim_server.list_users))
    .route("/scim/v2/Users", post(scim_server.create_user))
    .route("/scim/v2/Users/:id", get(scim_server.get_user))
    .route("/scim/v2/Users/:id", put(scim_server.replace_user))
    .route("/scim/v2/Users/:id", patch(scim_server.patch_user))
    .route("/scim/v2/Users/:id", delete(scim_server.delete_user))
    .route("/scim/v2/Groups", get(scim_server.list_groups))
    // ... etc

// Lifecycle events triggered by SCIM
// (hook in iam-pdp to synchronize policies)
scim_server.on_user_deactivated(|user_id| async move {
    // Revoke all active sessions
    engine.session_store().revoke_all_user_sessions(user_id).await?;
    // Revoke all API tokens
    engine.api_key_store().revoke_all_user_keys(user_id).await?;
    Ok(())
});
```

## References

- [RFC 7643 — SCIM Schema](https://www.rfc-editor.org/rfc/rfc7643)
- [RFC 7644 — SCIM Protocol](https://www.rfc-editor.org/rfc/rfc7644)
- [SCIM 2.0 — scim.cloud](https://scim.cloud/)
- [Okta — SCIM Provisioning](https://developer.okta.com/docs/concepts/scim/)
- [Azure AD — SCIM Provisioning](https://learn.microsoft.com/en-us/azure/active-directory/app-provisioning/use-scim-to-provision-users-and-groups)
