# Architecture

Express handles transport and Zod validates request boundaries. Auth routes use focused account and session services. Prisma uses the PostgreSQL driver adapter. An access-token request checks the database for current role and session state, so deployed API replicas share the same authorization data.

| Model        | Main invariants                                                                                                                                     |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| User         | UUID identity, unique normalized email enforced by PostgreSQL, Argon2id hash, current role, activity flag, and credential version                   |
| Session      | User FK, fixed expiry, nullable revocation timestamp, active-session lookup index                                                                   |
| RefreshToken | Session FK, unique SHA-256 digest, family ID, unique successor FK, retained rotation history, partial unique index for one active token per session |
| Document     | Owner FK and indexed owner/creation-time lookup                                                                                                     |

Deleting a user cascades to sessions, refresh history, and documents. The successor relation uses SET NULL on deletion. Retain rotated rows for at least the session lifetime so the service can recognize reuse. PostgreSQL stores Prisma dates as UTC application timestamps. The health endpoint reports process liveness. Startup connects to PostgreSQL and validates the signing key pair.

```mermaid
flowchart LR
  Browser -->|JSON and Bearer token| Express
  Browser -->|HttpOnly refresh cookie| Express
  Express --> Validation[Zod and request controls]
  Validation --> Auth[Authentication and authorization]
  Auth --> JOSE[Ed25519 signing and verification]
  Auth --> Prisma
  Prisma --> PostgreSQL
```
