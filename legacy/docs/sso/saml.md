# SAML 2.0

## What is it?

**SAML** (Security Assertion Markup Language) is an XML standard for exchanging authentication and
authorization information between parties. Version 2.0 was published by OASIS in 2005.

SAML is widely used in **enterprise** environments for SSO: an employee signs in once to their IdP
(Okta, Active Directory FS, PingIdentity), and can access all connected applications (Salesforce,
Google Workspace, etc.) without signing in again.

SAML uses XML, unlike OIDC which uses JSON. This is both its strength (maturity, enterprise support)
and its weakness (complexity, XML vulnerabilities).

## How does it work?

### Roles

- **Identity Provider (IdP)**: authenticates the user and issues assertions. E.g. Okta, ADFS,
  Keycloak.
- **Service Provider (SP)**: the application that consumes assertions. E.g. Salesforce, Jira, your
  app.

### The 3 types of SAML Assertions

1. **Authentication Assertion**: "this user authenticated at T with method M".
2. **Attribute Assertion**: "this user has the following attributes (email, roles, department...)".
3. **Authorization Decision Assertion**: (rarely used) "this user is authorized to do X".

### Bindings: how messages are transported

- **HTTP Redirect Binding**: messages are compressed (DEFLATE), Base64-encoded, and passed in URL
  parameters. Size-limited (~1 KB).
- **HTTP POST Binding**: messages are Base64-encoded in an auto-submitted HTML form. No size limit.
  The most common for responses.
- **SOAP Binding**: for back-channel exchanges (rare in standard SSO).

### SP-Initiated Flow (the most common)

```
User                 Service Provider (SP)       Identity Provider (IdP)
     │                       │                           │
     │  1. GET /app/resource  │                           │
     │ ──────────────────────►│                           │
     │                        │                           │
     │  2. No session         │                           │
     │  → Build AuthnRequest  │                           │
     │  → Redirect to IdP     │                           │
     │ ◄──────────────────────│                           │
     │                        │                           │
     │  3. GET /idp/sso?SAMLRequest=...                  │
     │ ──────────────────────────────────────────────────►│
     │                        │                           │
     │  4. Show IdP login     │                           │
     │ ◄──────────────────────────────────────────────────│
     │                        │                           │
     │  5. Enter credentials   │                           │
     │ ──────────────────────────────────────────────────►│
     │                        │                           │
     │  6. POST /sp/acs       │                           │
     │  SAMLResponse=<signed XML assertion>               │
     │ ◄──────────────────────────────────────────────────│
     │                        │                           │
     │  → auto-submitted form                             │
     │ ──────────────────────►│                           │
     │                        │  7. Verify the signature  │
     │                        │     Extract attributes    │
     │                        │     Create session        │
     │  8. Access the resource │                           │
     │ ◄──────────────────────│                           │
```

### SAMLResponse structure

```xml
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    ID="_abc123" Version="2.0" IssueInstant="2024-01-01T10:00:00Z"
    Destination="https://app.example.com/acs"
    InResponseTo="_request_id">
  
  <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
  
  <ds:Signature>
    <!-- XML signature of the assertions -->
  </ds:Signature>
  
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  
  <saml:Assertion ID="_assertion_id" Version="2.0"
      IssueInstant="2024-01-01T10:00:00Z">
    <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
    
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">
        alice@example.com
      </saml:NameID>
    </saml:Subject>
    
    <saml:Conditions NotBefore="2024-01-01T09:59:00Z"
                     NotOnOrAfter="2024-01-01T10:05:00Z">
      <saml:AudienceRestriction>
        <saml:Audience>https://app.example.com</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    
    <saml:AuthnStatement AuthnInstant="2024-01-01T10:00:00Z">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>
          urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport
        </saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
    
    <saml:AttributeStatement>
      <saml:Attribute Name="email">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="roles">
        <saml:AttributeValue>admin</saml:AttributeValue>
        <saml:AttributeValue>user</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
```

## What is it used for?

- **Enterprise SSO**: integration with Okta, ADFS, PingIdentity, Azure AD.
- **SaaS applications** for enterprise customers who have their own IdP.
- **Access to legacy applications** that do not support OIDC.
- **Cross-organization federation**: two organizations with their own IdPs.

## Key terms

- **ACS (Assertion Consumer Service)**: SP endpoint that receives SAMLResponses.
- **EntityID**: unique identifier of the IdP or SP (generally a URL).
- **Metadata XML**: document describing the capabilities of an IdP or SP (endpoints, certificates,
  formats...).
- **NameID**: user identifier in the assertion (email, persistent ID, transient...).
- **AuthnContextClassRef**: indicates the authentication method used by the IdP.
- **Binding**: transport protocol (Redirect, POST, SOAP).
- **SLO (Single Logout)**: SSO logout mechanism.

## SAML vulnerabilities

**XML Signature Wrapping (XSW)**: the attacker manipulates the XML structure to move the signed
element and inject unsigned content that the SP treats as authentic. Mitigation: use proven SAML
libraries, validate the XPath.

**XXE (XML External Entity)**: if the XML parser is not hardened, injection via XML entities.
Mitigation: disable external entities in the parser.

**Open Redirect**: if the redirect URL is not validated. Mitigation: strict validation of the
`Destination`.

## SAML vs OIDC comparison

| Criterion           | SAML 2.0                    | OIDC                        |
|---------------------|-----------------------------|-----------------------------|
| Format              | XML                         | JSON / JWT                  |
| Age                 | 2005                        | 2014                        |
| Complexity          | High                        | Moderate                    |
| Mobile support      | Difficult                   | Native                      |
| API support         | Not native                  | Native (OAuth 2.0)          |
| Enterprise support  | Universal                   | Growing                     |
| XML vulnerabilities | Yes (XSW, XXE)              | No                          |
| SSO logout          | Mature (SLO)                | BackChannel Logout          |

**Recommendation**: for new projects, prefer OIDC. SAML is required for legacy enterprise
integrations.

## In iam-pdp

```rust
use iam_pdp::sso::saml::{
    SamlServiceProvider, SamlConfig, SamlResponse, AttributeMapper,
};

// SP configuration
let saml_sp = SamlServiceProvider::builder()
    .entity_id("https://app.example.com/saml/metadata")
    .acs_url("https://app.example.com/saml/acs")
    // SP certificate to sign requests
    .sp_certificate(sp_cert_pem)
    .sp_private_key(sp_key_pem)
    // IdP certificate to verify responses
    .idp_metadata_url("https://idp.example.com/metadata.xml")
    // Mapping of SAML attributes to iam-pdp attributes
    .attribute_mapper(AttributeMapper::new()
        .map("email", "user.email")
        .map("roles", "user.roles")
        .map("department", "user.department"))
    .build()
    .await?;

// Generate the authentication request (redirect to the IdP)
let (redirect_url, request_id) = saml_sp
    .initiate_login("https://app.example.com/original-request")
    .await?;

// Process the SAML response (POST to /acs)
let saml_response_b64 = req.form_field("SAMLResponse")?;
let relay_state = req.form_field("RelayState").unwrap_or_default();

let ctx: AuthContext = engine
    .federation()
    .process_saml_response(saml_response_b64, relay_state, request_id)
    .await?;

// ctx.subject() → "alice@example.com"
// ctx.attributes().get("user.roles") → ["admin", "user"]
```

## References

- [SAML 2.0 Core — OASIS](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
- [SAML 2.0 Bindings —
  OASIS](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)
- [SAML 2.0 Profiles —
  OASIS](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)
- [OWASP — SAML
  Vulnerabilities](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/06-Session_Management_Testing/08-Testing_for_SAML_Vulnerabilities)
