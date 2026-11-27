# Threat model

Browser, HTTP API, PostgreSQL, and signing-key storage are distinct trust boundaries. Treat all incoming headers, bodies, cookies and JWT claims as untrusted until the relevant checks pass.

| Threat                              | Implemented control                                                         | Remaining limitation                                                              |
| ----------------------------------- | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Stolen access token                 | Short expiry, TLS deployment and active-session lookup                      | A stolen Bearer token can be used until expiry or revocation                      |
| Stolen refresh token                | HttpOnly Secure production cookie, digest at rest, rotation                 | A stolen unexpired cookie can be used before reuse is detected                    |
| Token replay                        | Strict refresh family revocation and access-session checks                  | Access JWTs are reusable while active                                             |
| Broken object-level authorization   | Owner scope in selects and writes, 404 for inaccessible rows                | New resource routes need explicit scope tests                                     |
| Broken function-level authorization | Role and permission middleware on admin routes                              | New operations must declare their policy                                          |
| Weak passwords                      | 15-character minimum and Argon2id with per-password salts                   | Length alone cannot prevent reused or compromised passwords                       |
| Account enumeration                 | Same generic login response and dummy hash for missing accounts             | Registration exposes duplicate email via 409 and timing may vary                  |
| Brute force                         | Ten login requests per 15 minutes per IP                                    | Per-process counters reset on restart and distributed attempts can evade them     |
| CSRF                                | Strict cookies, exact Origin check and required custom browser header       | Trusted-origin script execution defeats these checks                              |
| XSS-related token exposure          | HttpOnly refresh cookie and memory-only access tokens                       | Injected scripts on the allowed origin can make authenticated calls               |
| JWT algorithm confusion             | Exact Ed25519 allowlist, token type, issuer and audience checked            | Signing key and runtime library integrity remain essential                        |
| Signing-key compromise              | Separate public/private PEMs, asymmetric algorithm                          | No on-line key rotation. Replacing the key invalidates existing access JWTs       |
| Privilege escalation                | Registration fixes USER role, role updates require ADMIN and permission     | Compromised admin sessions retain authorized administrative capabilities          |
| Session fixation                    | Every login creates a fresh session and overwrites the cookie               | The caller needs to keep the access token paired with the correct browser session |
| Token reuse after logout            | Server revokes refresh family and checks session for each protected request | Requests that authenticated before revocation may finish                          |
