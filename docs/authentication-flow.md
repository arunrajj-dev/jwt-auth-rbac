# Authentication flows

Authentication establishes identity. Authorization uses that identity to decide access. A server-side session typically uses an opaque identifier and has the server look up state. A stateless signed access token can establish identity from its verified claims alone. This API uses a hybrid: the JWT authenticates the presented claims and a database lookup validates the session and supplies current identity.

A signed JWT is a Base64URL-encoded header and payload followed by a signature. The header names the signature algorithm and token type. The payload contains claims such as issuer (`iss`), audience (`aud`), subject (`sub`), issuance time (`iat`), expiry (`exp`), and token ID (`jti`). This service also uses `sid` for the session and `ver` for the credential version. Anybody who has the token can decode its header and payload. Base64URL changes representation and signing protects integrity. Encryption, as with JWE, separately provides confidentiality. Keep secrets and unnecessary PII out of the JWT.

The server trusts the configured key and expected algorithm, issuer and audience. It verifies claims before using UUIDs in lookups. It trusts the database for role, active status, and session state. HTTPS protects the transport. An access token is short-lived and goes in the Authorization header. A refresh token has higher lifetime and a narrower purpose. It only goes in the browser refresh cookie and is hashed at rest.

HTTP 401 signifies missing or unusable credentials. HTTP 403 signifies rejected authorization or request policy. The protected-route disabled-account response is 403. Disabled login uses the same generic 401 as other credential failures.

Run `npm run demo` to decode synthetic JWT claims, verify a current token, and see expiry enforcement.

## Registration

```mermaid
sequenceDiagram
  participant C as Client
  participant A as API
  participant P as PostgreSQL
  C->>A: Email and password
  A->>A: Normalize email, validate input, hash password
  A->>P: Insert user with USER role
  alt New email
    P-->>A: Public user fields
    A-->>C: 201 Created
  else Duplicate email
    A-->>C: 409 Conflict
  end
```

## Login and access-token issuance

```mermaid
sequenceDiagram
  participant C as Client
  participant A as API
  participant P as PostgreSQL
  C->>A: Email and password with origin and CSRF header
  A->>A: Rate limit and validate
  A->>P: Load account
  A->>A: Verify Argon2id hash
  A->>P: Lock account and create session and token digest
  A->>A: Sign access JWT
  A-->>C: Access token JSON and refresh cookie
```

## Protected requests

```mermaid
flowchart TD
  Request --> Bearer{Bearer token present and valid?}
  Bearer -->|No| Unauthorized[401]
  Bearer -->|Yes| Session{Live session and credential version?}
  Session -->|No| Unauthorized
  Session -->|Yes| Active{Account active?}
  Active -->|No| Forbidden[403]
  Active -->|Yes| Identity[Attach typed identity and current role]
  Identity --> Authorization
```
