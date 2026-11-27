# Interview questions

The portal and onboarding scenarios are illustrative. Code fragments use identifiers from the project or simplify the design under discussion.

## 1. What is authentication?

**30-second answer.** Authentication establishes the identity behind a request by checking a credential and its state.

**Two-minute explanation.** At login, the API verifies the password against the stored Argon2id hash. It then creates a session. On later requests, it verifies a signed access token and checks the session in PostgreSQL. This gives each request a current account identity.

```ts
const auth = authenticate(db, tokens);
```

**Use case.** A candidate signs in before accessing their onboarding checklist.

**Trade-offs.** A database check makes disablement effective on later requests and adds a database dependency.

**Common misconception.** A successful login does not grant every application permission.

**Follow-up.** How would you handle identity during a database outage?

## 2. What is authorization?

**30-second answer.** Authorization decides whether an authenticated caller may perform a specific action on a resource.

**Two-minute explanation.** Permissions gate the operation, and a scope predicate identifies the rows that caller may touch. Both decisions belong on the server. A valid identity can still receive 403 for an administrative function or 404 for an inaccessible document.

```ts
requirePermission("documents:update");
```

**Use case.** An onboarding coordinator can read candidate records but only edit assigned records.

**Trade-offs.** A role matrix is easy to review, and explicit scopes add policy work for each resource.

**Common misconception.** Hiding a button in the UI provides no API authorization.

**Follow-up.** Where would you enforce authorization for background jobs?

## 3. What is the difference between authentication and authorization?

**30-second answer.** Authentication answers who made the request. Authorization answers what that identity may do.

**Two-minute explanation.** A signed token, its claims and the database session identify the caller. A separate permission check evaluates the requested action. A separate row predicate may then check which object is in scope. These steps carry different error and audit semantics.

```ts
router.get("/", authenticateRequest, requirePermission("users:read"), listUsers);
```

**Use case.** A service provider signs into a portal and can access records assigned to that provider.

**Trade-offs.** Separate layers make reuse and testing easier, and developers must wire each route correctly.

**Common misconception.** A 401 credential failure differs from a 403 permission denial.

**Follow-up.** When would you hide a forbidden resource with 404?

## 4. What is JWT?

**30-second answer.** JWT is a compact format for representing claims. This API uses signed access JWTs.

**Two-minute explanation.** A standard JOSE library creates and verifies the signed representation. The access token carries verified references to a user and session. The verifier pins the expected algorithm, issuer, audience and type. A database lookup establishes live session state.

```ts
const claims = await tokens.verify(accessToken);
```

**Use case.** An API verifies a short-lived access token issued for its own audience.

**Trade-offs.** Self-contained claims simplify verification across services. Session checks lower the revocation window at the cost of a database read.

**Common misconception.** JWT itself is a format, with security depending on signing or encryption and proper verification.

**Follow-up.** When would an opaque access token be simpler?

## 5. What are the three parts of a JWT?

**30-second answer.** A compact signed JWT has a protected header, a claims payload, and a signature.

**Two-minute explanation.** The first two Base64URL segments identify how the token is signed and carry the claims. The final segment authenticates the exact encoded header and payload. Decoding helps inspection. Signature and claim verification must happen before trusting the contents.

```ts
const header = decodeProtectedHeader(syntheticToken);
```

**Use case.** A developer checks the audience claim in a synthetic token during integration debugging.

**Trade-offs.** Compact serialization suits HTTP headers. Browsers, reverse proxies and servers still impose header size limits.

**Common misconception.** The three-segment description applies to compact signed tokens. Compact JWE uses five segments.

**Follow-up.** Which parts are covered by the signature?

## 6. Is a JWT encrypted?

**30-second answer.** A signed JWT exposes readable claims. A JWE can provide confidentiality.

**Two-minute explanation.** Base64URL is an encoding that any holder can reverse. The signature demonstrates integrity and issuer authenticity if the key and claims validate. Encryption serves confidentiality and requires its own keys and recipient policy. Keep sensitive fields out of access claims.

```ts
const readableClaims = decodeJwt(syntheticToken);
```

**Use case.** An admin portal carries a user identifier instead of a private candidate record in a token.

**Trade-offs.** Encryption adds key lifecycle and debugging complexity. Minimal claims reduce exposure.

**Common misconception.** Signing protects integrity. Reading the payload requires no private key.

**Follow-up.** Would HTTPS alone protect a token that gets logged?

## 7. How does JWT signature verification work?

**30-second answer.** The verifier uses a configured public key and a fixed algorithm policy to authenticate the encoded header and claims.

**Two-minute explanation.** For Ed25519, the issuer signs using its private key. The verifier applies the trusted public key to the JWT signing input and signature with JOSE. It then checks token type and claims including expiry, issuer and audience before using them. A public-key holder can verify independently.

```ts
await jwtVerify(token, publicKey, { algorithms: ["Ed25519"], issuer, audience });
```

**Use case.** Several services verify issuer tokens without sharing the signing key.

**Trade-offs.** Asymmetric signing limits private-key distribution. It requires key management and a replacement plan.

**Common misconception.** A valid signature still needs claim validation and expected token policy.

**Follow-up.** How would you handle two trusted keys during rollover?

## 8. What is the difference between access and refresh tokens?

**30-second answer.** An access token authorizes API requests for a short period. A refresh token starts a renewal transaction for its session.

**Two-minute explanation.** The client presents the signed access token as Bearer credentials. The refresh credential is a random opaque value delivered in a protected cookie. The server stores its digest, checks expiry, and rotates it every time it issues a new access token.

```ts
req.get("authorization");
```

**Use case.** An admin reviews records during a working session while access tokens expire periodically.

**Trade-offs.** Short access lifetimes limit reuse. Refresh tokens extend sessions and need stronger lifecycle controls.

**Common misconception.** Access tokens and refresh tokens should have distinct purposes and validation paths.

**Follow-up.** What could happen if an API accepts a refresh token as a Bearer token?

## 9. Where should access tokens be stored?

**30-second answer.** This browser design keeps access tokens in application memory and sends them as Bearer credentials.

**Two-minute explanation.** The short-lived token is available to the running UI. A reload loses that state, so a guarded refresh call can establish fresh in-memory credentials. The refresh cookie is HttpOnly, Secure in production and restricted to the same site. Keep tokens out of URLs and telemetry.

```ts
const headers = { Authorization: `Bearer ${accessToken}` };
```

**Use case.** A candidate onboarding page recovers its session after reload by calling refresh.

**Trade-offs.** Memory limits persistence. Code running in the trusted page can still use the credentials.

**Common misconception.** HttpOnly mitigates cookie reads and cannot prevent an injected script from making requests.

**Follow-up.** How would a backend-for-frontend change browser credential storage?

## 10. What is refresh-token rotation?

**30-second answer.** Every successful refresh consumes the current credential and creates a successor.

**Two-minute explanation.** The API hashes the presented token, locks the account row, validates the existing state and commits the predecessor and successor changes together. After commit it returns the new cookie and access token. Retaining the old digest makes reuse detectable.

```ts
const issued = await sessions.rotate(refreshCookie);
```

**Use case.** A service provider's browser refreshes its portal session after the access JWT expires.

**Trade-offs.** Rotation improves visibility into reuse, and strict replay handling penalizes duplicate legitimate requests.

**Common misconception.** Issuing a new token while the previous token remains active leaves two valid credentials.

**Follow-up.** How do you handle a response lost after commit?

## 11. How can refresh-token reuse be detected?

**30-second answer.** Keep the used token's digest and successor link. A later use of that predecessor triggers family revocation.

**Two-minute explanation.** The same transaction lock used for rotation forces simultaneous requests to see committed state in order. A repeated predecessor marks the session and family revoked before the error reaches the client. Other sessions belonging to the same account remain usable.

```ts
if (previous.replacedByTokenId) await revoke(tx, userId, sessionId);
```

**Use case.** An old refresh credential reappears after a browser has already rotated it.

**Trade-offs.** Retaining history consumes storage. Early cleanup reduces detection coverage.

**Common misconception.** Raising an exception inside the transaction would roll back the revocation.

**Follow-up.** Why must clients coordinate refreshes across tabs?

## 12. What happens when a JWT expires?

**30-second answer.** The API rejects the expired JWT. The client can separately refresh while the session is active.

**Two-minute explanation.** The verifier compares current time to the signed expiration claim. The client can use the refresh cookie through the guarded endpoint and retry with a fresh JWT. An expired or revoked refresh session requires sign-in. A short access lifetime never extends the absolute session lifetime.

```ts
await tokens.verify(accessToken); // Rejects expired claims.
```

**Use case.** A candidate returns to an open tab after stepping away.

**Trade-offs.** Short expiries reduce the time for stolen access-token use and increase renewal frequency.

**Common misconception.** Reading an expired token's claims gives no authority to use it.

**Follow-up.** What clock-skew policy would you use across hosts?

## 13. How do you implement logout with JWT?

**30-second answer.** Revoke the server-side session and refresh family, then check that state on every authenticated request.

**Two-minute explanation.** A token remains signed after logout. This project's session lookup rejects credentials for a revoked session. Logout-all covers all sessions for the account. The browser also drops in-memory access state and receives a clearing cookie. Already authenticated work can still complete.

```ts
await sessions.logout(userId, sessionId);
```

**Use case.** An operator signs out from a shared workstation and revokes other sessions if needed.

**Trade-offs.** Stateful revocation gives faster enforcement and makes authentication depend on shared state.

**Common misconception.** Clearing the browser cookie alone leaves captured credentials usable.

**Follow-up.** How would a stateless API bound access after logout?

## 14. What is the difference between 401 and 403?

**30-second answer.** 401 means the necessary authentication is missing or invalid. 403 means the request is denied by policy.

**Two-minute explanation.** An absent, malformed or expired Bearer token returns 401. A verified caller without the requested permission receives 403. This API also uses 403 for its disabled-account and CSRF policies. Scoped resources use 404 so existence is hidden.

```ts
throw unauthorized("TOKEN_EXPIRED");
```

**Use case.** A logged-out candidate must sign in. A signed-in candidate cannot access admin screens.

**Trade-offs.** Precise errors help clients. A privacy policy can deliberately reduce resource detail.

**Common misconception.** A valid session can receive either successful or denied authorization responses.

**Follow-up.** When should an HTTP 401 include a WWW-Authenticate challenge?

## 15. What is RBAC?

**30-second answer.** Role-based access control groups rights by organizational role.

**Two-minute explanation.** Users receive roles from trusted administration or safe registration defaults. The service maps roles to permissions centrally and checks the current role. RBAC is suited to predictable job functions. Document ownership provides finer scope.

```ts
requireRole("ADMIN");
```

**Use case.** Admin, service-provider manager and user roles receive different portal access.

**Trade-offs.** Few stable roles are easy to audit. Encoding every exception as a new role can cause role proliferation.

**Common misconception.** A role alone does not determine ownership of a specific document.

**Follow-up.** How would you add a review-only job function?

## 16. What is permission-based authorization?

**30-second answer.** A route asks for a named ability, such as users:read, and the policy decides whether the caller has it.

**Two-minute explanation.** Permissions express operations and are mapped from roles in this implementation. Routes can share policies without repeatedly embedding every allowed role. Sensitive routes may add role and scope restrictions. The handler still has to apply its row policy.

```ts
requirePermission("users:read");
```

**Use case.** A manager and admin both list users, while role changes are limited to admins.

**Trade-offs.** Action-level permissions are reusable and need consistent names and ownership rules.

**Common misconception.** Checking a permission across a collection does not imply access to every item.

**Follow-up.** How would you audit which routes use a permission?

## 17. What is the difference between RBAC and ABAC?

**30-second answer.** RBAC uses assigned roles. Attribute-based access control evaluates conditions over subject, object, action or context.

**Two-minute explanation.** An RBAC rule can grant managers document read access. An attribute rule could grant document changes only when ownerId matches the caller or both belong to the same tenant. The project combines role decisions with object attributes. Larger systems may add policy engines when rules warrant them.

```ts
const scope = { ownerId: identity(req).id };
```

**Use case.** A service-provider manager can read cases but edit only cases in their own scope.

**Trade-offs.** Attribute rules express finer conditions. More conditions increase policy testing and audit cost.

**Common misconception.** RBAC and attribute checks can operate together.

**Follow-up.** When would a centralized policy engine help?

## 18. How do you prevent privilege escalation?

**30-second answer.** Derive identity and roles from trusted server-side state and gate every privileged change.

**Two-minute explanation.** Registration uses a strict input schema and forces the default role. Role updates require authenticated admin permission. Protected requests look up the current role. Object ownership and session ownership are checked independently and database constraints enforce the underlying relationships.

```ts
const role = "USER"; // Public registration default.
```

**Use case.** A candidate cannot add an admin role to their registration body.

**Trade-offs.** Fast role propagation requires current state. Administrative actions also need operational oversight.

**Common misconception.** Role fields sent by a client cannot establish privileges.

**Follow-up.** How would you review or audit changes to admin roles?

## 19. What is Broken Object Level Authorization?

**30-second answer.** BOLA occurs when an authorized operation reaches an object outside the caller's allowed scope.

**Two-minute explanation.** A user may have documents:update and still be unable to change a document owned by another user. Scope the database operation by both ID and ownerId. Keep the check inside writes and make foreign and missing IDs produce the same response when privacy requires it.

```ts
await db.document.deleteMany({ where: { id, ownerId: caller.id } });
```

**Use case.** A candidate may edit their own checklist attachments only.

**Trade-offs.** Query scoping is efficient and requires explicit policies for each data path.

**Common misconception.** UUIDs make guessing harder. A leaked ID still needs an authorization check.

**Follow-up.** How would this apply to bulk edit endpoints?

## 20. How do you secure password storage?

**30-second answer.** Hash passwords with a vetted, deliberately expensive password hashing algorithm and unique salts.

**Two-minute explanation.** Argon2id stores its algorithm settings and salt in the encoded hash. Store that hash only, verify through the library, and exclude passwords and hashes from logs and responses. Use reasonable length limits and a generic login error. Review the hashing parameters as hardware and policy change.

```ts
const passwordHash = await hashPassword(password);
```

**Use case.** Registration stores a hash even when all users choose the same test password.

**Trade-offs.** Higher costs slow offline guessing and consume more application resources during login.

**Common misconception.** Encryption is reversible. A fast digest makes password guessing cheap.

**Follow-up.** How would you upgrade existing password hashes?

## 21. Why use Argon2id?

**30-second answer.** Argon2id is a memory-hard password hashing algorithm that raises the cost of guessing after a database leak.

**Two-minute explanation.** It blends data-independent and data-dependent access patterns. Configure memory, time and parallelism through the maintained library. The project uses 19 MiB, two iterations and one lane. Benchmark concurrent login load and adjust settings for the host budget.

```ts
await hash(password, { type: argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
```

**Use case.** An admin portal stores password hashes in PostgreSQL and verifies them in the API.

**Trade-offs.** More memory improves attacker cost but reduces available concurrent work.

**Common misconception.** Salts prevent hash reuse across passwords. They are public parameters.

**Follow-up.** What would you measure before raising the cost?

## 22. How do you protect login endpoints from brute-force attacks?

**30-second answer.** Limit attempts, use generic failure responses, and track repeated failures safely.

**Two-minute explanation.** This project applies a per-process 10-request IP limit over 15 minutes and verifies a dummy hash for unknown accounts. In a larger deployment you could use a shared edge limiter and layer account and network signals, balancing lockout and abuse risk.

```ts
rateLimit({ windowMs: 900000, limit: 10 });
```

**Use case.** An admin login limits repeated failed attempts from a shared source address.

**Trade-offs.** IP limits affect shared networks and distributed attempts can bypass them. Trusting arbitrary forwarded IPs can undermine limits.

**Common misconception.** Rate limits complement password hashing and stronger authentication controls.

**Follow-up.** What changes behind a reverse proxy?

## 23. How do you handle role changes when access tokens are already issued?

**30-second answer.** Look up the current role during authentication, or revoke stale role claims with a version check.

**Two-minute explanation.** This JWT carries identity and session references. PostgreSQL supplies the current role before the permission middleware runs. A demotion therefore applies on the next request even with the same signed token. Password changes additionally bump the credential version.

```ts
req.identity = { ...currentUser, sessionId };
```

**Use case.** An onboarding administrator removes a manager role after a team transfer.

**Trade-offs.** Lookup yields fresh permissions at database cost. Existing in-flight requests may finish under their earlier snapshot.

**Common misconception.** A JWT remains useful even when permissions come from a live database check.

**Follow-up.** How would caching change revocation guarantees?

## 24. How do you protect refresh-token cookies against CSRF?

**30-second answer.** Restrict cookie scope, validate the browser Origin, and require a custom header on cookie-changing endpoints.

**Two-minute explanation.** The production cookie is host-only, Secure, HttpOnly and SameSite=Strict. A hostile origin cannot read a credentialed response or attach the required header without successful preflight. The API independently checks exact Origin and header values. Use HTTPS and deploy the UI and API same-site.

```ts
if (req.get("origin") !== origin || req.get("x-csrf-protection") !== "1") throw forbidden();
```

**Use case.** An admin browser refreshes from an approved same-site frontend origin.

**Trade-offs.** Strict cookies and an exact allowlist constrain deployment layouts. XSS on the allowed origin remains a risk.

**Common misconception.** HttpOnly prevents direct script access to cookies. It does not itself prevent cross-site requests.

**Follow-up.** Why check Origin even with a restrictive CORS policy?

## 25. How would you design authentication for a multi-tenant SaaS application?

**30-second answer.** Keep account identity distinct from tenant membership, and require tenant-scoped authorization for every resource operation.

**Two-minute explanation.** Model memberships with per-tenant roles. Resolve the requested tenant against authenticated membership and scope all object queries and background work. Add composite keys or row-level security for defense in depth. Separate global administrators from tenant operators, audit sensitive updates, and exercise cross-tenant cases.

```ts
const scope = { tenantId: verifiedMembership.tenantId, id };
```

**Use case.** A service provider and a candidate belong to one organization. The operator may have different roles across organizations. This project is single-tenant.

**Trade-offs.** Shared schemas reduce overhead but require rigorous isolation. Separate databases improve some boundaries and raise operational costs.

**Common misconception.** A tenant ID from a route or claim cannot substitute for a membership check.

**Follow-up.** How would you handle session revocation across tenants?
