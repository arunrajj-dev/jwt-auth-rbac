# Token lifecycle

An access token defaults to 15 minutes. Its lifetime never extends the server-side session. A refresh token contains 32 random bytes and expires with its session, seven days by default. The SHA-256 hash is enough for lookup because the input has 256 bits of randomness. A slow password hash serves a different purpose for human-chosen secrets. Argon2 and JOSE handle their own cryptographic verification. The CSRF header is a public browser request marker.

Login, refresh, password changes, and explicit revocation lock the same account row. In a refresh transaction at READ COMMITTED, the second requester waits for the first and rereads the refresh record under the lock. Successful rotation marks the predecessor revoked, inserts one successor, links the predecessor to it, and updates session activity. A partial unique index permits only one unrevoked token per session. Signing occurs before commit. A signing failure rolls back all rotation writes. Reuse commits session and refresh revocation before returning the 401.

Stored digest and successor IDs are unique. One session is one family. Strict reuse detection treats legitimate duplicate refreshes as reuse. Serialize refresh calls across browser tabs and reauthenticate if a refresh response is lost after commit. Clients should avoid automatic retries of refresh requests.

Access-token revocation is enforced through the session lookup on each new authenticated request. The JWT signature remains cryptographically valid until expiry. Logout invalidates the database session. Password changes also increment the credential version and invalidate all sessions. Role changes preserve the session and update subsequent permission decisions. Disablement blocks login, refresh and protected requests while inactive. Revoke existing sessions during disablement if they should stay unusable after reactivation.

## Expiry and refresh

```mermaid
sequenceDiagram
  participant C as Client
  participant A as API
  C->>A: Request with expired access token
  A-->>C: 401 TOKEN_EXPIRED
  C->>A: Refresh cookie and CSRF header
  A-->>C: New access token and rotated cookie
  C->>A: Retry with new Bearer token
```

## Refresh rotation

```mermaid
flowchart TD
  Token[Hash presented cookie] --> Lookup[Find token and account]
  Lookup --> Lock[Lock user row in transaction]
  Lock --> State[Re-read and validate token and session]
  State --> Successor[Insert successor and mark predecessor used]
  Successor --> Sign[Sign access token]
  Sign --> Commit[Commit and set new cookie]
```

## Refresh-token reuse

```mermaid
flowchart TD
  Known[Known refresh digest] --> State{Already linked to successor?}
  State -->|No| Rotate[Rotate active token]
  State -->|Yes| Revoke[Revoke session and family]
  Revoke --> Commit[Commit revocation]
  Commit --> Reject[401 REFRESH_REUSED]
```

## Logout and revocation

```mermaid
sequenceDiagram
  participant C as Client
  participant A as API
  participant P as PostgreSQL
  C->>A: Logout with Bearer token and CSRF header
  A->>P: Revoke session and refresh family
  A-->>C: 204 and cookie expiry
  C->>A: Later request with old access token
  A->>P: Validate session
  A-->>C: 401 SESSION_REVOKED
```
