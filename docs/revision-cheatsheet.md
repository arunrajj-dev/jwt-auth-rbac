# Revision cheatsheet

- **Identity** comes from a validated Bearer token plus a current account and session lookup.
- **Permissions** come from the server-side role mapping. **Ownership** comes from a scoped database query.
- **JWT** carries signed claims in readable encoding. Pin the signature algorithm and validate `typ`, `iss`, `aud`, `sub`, `iat`, `exp`, `jti`, `sid`, and `ver`.
- **Password hashing** uses salted Argon2id at 19 MiB memory, two passes, and one lane.
- **Refresh** uses 32 random bytes and retains only the SHA-256 digest. A row lock serializes rotation and revocation.
- **Reuse** revokes the whole family, including any winner from a concurrent refresh.
- **Logout** changes database state. The next access-token authorization check observes revocation.
- **CSRF** checks exact Origin and a header required by the server. Browser rules prevent untrusted origins from attaching the header to a credentialed cross-origin request.
- **HTTP errors** use 401 for invalid credentials, 403 for denied permissions or request policy, and 404 for a missing or inaccessible object.
