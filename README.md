# JWT Authentication and RBAC

A standalone Express 5 and TypeScript API for studying authentication, role-based authorization, and resource ownership. It uses PostgreSQL and Prisma for durable sessions, Zod for request validation, Argon2id for passwords, and JOSE for Ed25519 JWTs.

- Register and sign in with normalized email and a password.
- Authenticate with short-lived access tokens and current account and session state.
- Authorize by role, permission, and document ownership.
- Rotate refresh cookies, detect reuse, and revoke one or all sessions.
- Correlate safe JSON errors and authentication events with server-generated request IDs.

```mermaid
flowchart LR
  Client -->|JSON and access JWT| API[Express API]
  Client -->|Refresh cookie| API
  API --> JOSE[Ed25519 signer and verifier]
  API --> Prisma
  Prisma --> PostgreSQL
```

## Run locally

Use Node.js 26 LTS (24.13+ LTS is also supported), npm, and Docker with Compose. PostgreSQL 18 can also run directly if you adjust the database URL.

```sh
npm ci
cp .env.example .env
```

On PowerShell use `Copy-Item .env.example .env`. Set a local `POSTGRES_PASSWORD` and the matching password in `DATABASE_URL` (URL-encode it for the connection string). Generate development keys, start the database, and deploy the checked-in migration.

```sh
npm run keys
docker compose up -d --wait
npx prisma migrate deploy
npm run dev
```

The service listens on port 3000 by default. `npm run build` compiles TypeScript and `npm start` runs the compiled service. `npm run demo` runs the JWT example with an ephemeral key. Run `npm run seed` with `SEED_EMAIL`, `SEED_PASSWORD`, and `SEED_ROLE` set to create a development account. The seed refuses production mode.

| Variable               | Purpose                                             |
| ---------------------- | --------------------------------------------------- |
| `NODE_ENV`             | Use `production` with HTTPS and Secure cookies      |
| `PORT`                 | HTTP listener port, default 3000                    |
| `POSTGRES_PASSWORD`    | Local Compose database password                     |
| `DATABASE_URL`         | PostgreSQL connection URL for app and migrations    |
| `APP_ORIGIN`           | One exact browser origin, including scheme and port |
| `JWT_PRIVATE_KEY_PATH` | PKCS#8 Ed25519 private PEM path                     |
| `JWT_PUBLIC_KEY_PATH`  | Matching SPKI public PEM path                       |
| `ACCESS_TTL_SECONDS`   | Access lifetime, default 900                        |
| `SESSION_TTL_SECONDS`  | Absolute session lifetime, default 604800           |
| `TEST_DATABASE_URL`    | Separate loopback database named `jwt_auth_test`    |

## API

Successful JSON responses use `{ "data": ... }`. Date values serialize as ISO 8601 strings. A public user contains `id`, `email`, `role`, `isActive`, `createdAt`, and `updatedAt`. A session entry contains `id`, `createdAt`, `expiresAt`, `lastUsedAt`, and nullable `userAgent`. A document contains `id`, `title`, `ownerId`, `createdAt`, and `updatedAt`. IDs are UUIDs.

Bearer routes require `Authorization: Bearer <accessToken>`. Routes marked CSRF require an exact `Origin` match and `X-CSRF-Protection: 1`. JSON bodies reject extra fields. Document titles are trimmed and limited to 200 characters. Passwords for registration and updates contain 15 to 128 characters.

| Method and path                   | Input and access                                  | Success                                                |
| --------------------------------- | ------------------------------------------------- | ------------------------------------------------------ |
| GET `/health`                     | Public                                            | 200 `{status: "ok"}`                                   |
| POST `/api/auth/register`         | Public, `{email, password}`                       | 201 public user with role USER                         |
| POST `/api/auth/login`            | CSRF, `{email, password}`                         | 200 token response and refresh cookie                  |
| POST `/api/auth/refresh`          | Refresh cookie and CSRF                           | 200 token response and rotated cookie                  |
| POST `/api/auth/logout`           | Bearer and CSRF                                   | 204, revoke current session and clear cookie           |
| POST `/api/auth/logout-all`       | Bearer and CSRF                                   | 204, revoke all sessions and clear cookie              |
| POST `/api/auth/password`         | Bearer and CSRF, `{currentPassword, newPassword}` | 204, change password, revoke sessions and clear cookie |
| GET `/api/auth/me`                | Bearer                                            | 200 public user plus `sessionId`                       |
| GET `/api/auth/sessions`          | Bearer                                            | 200 list of caller's active sessions                   |
| DELETE `/api/auth/sessions/:id`   | Bearer, CSRF, and session owner                   | 204, clear cookie if current session                   |
| GET `/api/admin/users`            | ADMIN or MANAGER                                  | 200 up to 100 public users, newest first               |
| PATCH `/api/admin/users/:id/role` | ADMIN, `{role}`                                   | 200 public user                                        |
| GET `/api/documents`              | Bearer, role-scoped                               | 200 up to 100 documents, newest first                  |
| POST `/api/documents`             | Bearer, `{title}`                                 | 201 document owned by caller                           |
| GET `/api/documents/:id`          | Bearer and read scope                             | 200 document                                           |
| PATCH `/api/documents/:id`        | Bearer and write scope, `{title}`                 | 200 updated document                                   |
| DELETE `/api/documents/:id`       | Bearer and write scope                            | 204                                                    |

The login and refresh response data contains `accessToken`, `tokenType: "Bearer"`, and `expiresIn` in seconds. Error responses use `{"error":{"code":"FORBIDDEN","message":"Access denied","requestId":"<uuid>"}}`. Common statuses include 400 for invalid input, 401 for invalid or expired credentials, 403 for denied authorization or CSRF, 404 for missing or inaccessible objects, 409 for duplicate email, and 429 for login throttling. The same request ID appears in the `X-Request-Id` header and sanitized logs. Unexpected failures return a generic 500.

### Examples

Examples use a POSIX shell and synthetic credentials. Run them against your local development instance.

```sh
curl -sS http://localhost:3000/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"reader@example.test","password":"a local example passphrase"}'

curl -sS -c .env.cookies http://localhost:3000/api/auth/login \
  -H 'Origin: http://localhost:3000' -H 'X-CSRF-Protection: 1' \
  -H 'Content-Type: application/json' \
  -d '{"email":"reader@example.test","password":"a local example passphrase"}'
```

Set `ACCESS_TOKEN` to the login response's access token.

```sh
curl -sS http://localhost:3000/api/auth/me \
  -H "Authorization: Bearer $ACCESS_TOKEN"

curl -sS http://localhost:3000/api/documents \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"title":"Interview notes"}'

curl -sS -b .env.cookies -c .env.cookies -X POST http://localhost:3000/api/auth/refresh \
  -H 'Origin: http://localhost:3000' -H 'X-CSRF-Protection: 1'
```

Keep the example cookie jar local and remove it when finished.

### Permissions and document scope

| Permission                | USER   | MANAGER | ADMIN   |
| ------------------------- | ------ | ------- | ------- |
| `users:read`              | Denied | Allowed | Allowed |
| `users:update`            | Denied | Denied  | Allowed |
| `users:delete` (reserved) | Denied | Denied  | Allowed |
| `documents:create`        | Own    | Own     | Own     |
| `documents:read`          | Own    | All     | All     |
| `documents:update`        | Own    | Own     | All     |
| `documents:delete`        | Own    | Own     | All     |

## Session and browser security

A new login creates a distinct session. PostgreSQL stores the refresh digest and rotation history. Refresh replaces the current token within a transaction. A reused predecessor revokes its family, including a successor created by a concurrent request. Logging out or changing the password revokes the affected access and refresh sessions at the next authentication check. Role changes apply on the next request. Access verification depends on PostgreSQL availability.

Keep browser access tokens in memory. Send refresh tokens in the HttpOnly, SameSite=Strict cookie. Production uses the Secure `__Host-refresh` cookie with path `/` and no Domain. Deploy the UI and API in the same schemeful site, send credentialed requests from the allowed origin, and enforce HTTPS on the API. The custom header triggers CORS preflight for cross-origin browser calls. The server independently validates the exact origin and header on routes that read or change the cookie.

Login throttling is per process and IP. If a reverse proxy fronts the app, the default Express proxy policy sees the proxy IP, so rate-limit at an appropriately configured edge. Strict reuse handling can sign out clients after concurrent refresh or a lost response. Other scope limits include a single signing key pair, no MFA, no public password-reset flow, registration duplicate-email disclosure, capped lists, and no automated expired-session cleanup.

## Checks

```sh
npm run typecheck
npm run lint
npm run format:check
npm run build
npm run test:unit
```

Create a separate local database named `jwt_auth_test` for integration testing. For Compose, run `docker compose exec postgres createdb -U jwt_app jwt_auth_test`. Set `TEST_DATABASE_URL` to that database using loopback and the local PostgreSQL credentials. Then run `npm run test:integration` or `npm test`. The suite creates and removes a uniquely named schema and does not use the app's `DATABASE_URL`.

## Design and interview notes

- [Architecture and data model](docs/architecture.md)
- [Authentication and JWT flows](docs/authentication-flow.md)
- [Authorization and ownership](docs/authorization-flow.md)
- [Refresh and logout lifecycle](docs/token-lifecycle.md)
- [Threat model](docs/threat-model.md)
- [Interview questions](docs/interview-questions.md)
- [Revision cheatsheet](docs/revision-cheatsheet.md)
- [Learning progress](docs/learning-progress.md)
