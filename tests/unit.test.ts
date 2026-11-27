import { randomUUID } from "node:crypto";
import { exportPKCS8, exportSPKI, generateKeyPair, SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { createTokens } from "../src/security/jwt.js";
import { hashPassword, verifyPassword } from "../src/security/password.js";
import { permissions } from "../src/security/permissions.js";

describe("passwords", () => {
  it("uses Argon2id with unique salts and checks the supplied password", async () => {
    const password = "a long test password";
    const first = await hashPassword(password);
    expect(first).toMatch(/^\$argon2id\$/);
    expect(await hashPassword(password)).not.toBe(first);
    expect(await verifyPassword(first, password)).toBe(true);
    expect(await verifyPassword(first, "wrong")).toBe(false);
  });
});

describe("JWT verification", () => {
  let tokens: Awaited<ReturnType<typeof createTokens>>;
  let signingKey: CryptoKey;
  const userId = randomUUID();
  const sessionId = randomUUID();
  beforeAll(async () => {
    const pair = await generateKeyPair("Ed25519", { extractable: true });
    signingKey = pair.privateKey;
    tokens = await createTokens(
      await exportPKCS8(pair.privateKey),
      await exportSPKI(pair.publicKey),
      900,
    );
  });

  it("returns validated identity claims", async () => {
    expect(await tokens.verify(await tokens.sign(userId, sessionId, 0))).toMatchObject({
      sub: userId,
      sid: sessionId,
      ver: 0,
    });
  });

  it("rejects malformed input", async () => {
    await expect(tokens.verify("not a jwt")).rejects.toThrow();
  });

  it("rejects an expired token", async () => {
    await expect(tokens.verify(await tokens.sign(userId, sessionId, 0, 1))).rejects.toMatchObject({
      code: "ERR_JWT_EXPIRED",
    });
  });

  it("rejects a signature from a different key", async () => {
    const pair = await generateKeyPair("Ed25519", { extractable: true });
    const other = await createTokens(
      await exportPKCS8(pair.privateKey),
      await exportSPKI(pair.publicKey),
      900,
    );
    await expect(tokens.verify(await other.sign(userId, sessionId, 0))).rejects.toMatchObject({
      code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
    });
  });

  it.each([
    ["foreign-issuer", "jwt-auth-rbac-api", userId],
    ["jwt-auth-rbac", "foreign-audience", userId],
    ["jwt-auth-rbac", "jwt-auth-rbac-api", "invalid-subject"],
  ])("rejects unexpected claims (%s, %s, %s)", async (issuer, audience, subject) => {
    const token = await new SignJWT({ sid: sessionId, ver: 0 })
      .setProtectedHeader({ alg: "Ed25519", typ: "at+jwt" })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject(subject)
      .setJti(randomUUID())
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(signingKey);
    await expect(tokens.verify(token)).rejects.toThrow();
  });

  it("rejects a token signed using a different algorithm", async () => {
    const pair = await generateKeyPair("ES256");
    const token = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", typ: "at+jwt" })
      .sign(pair.privateKey);
    await expect(tokens.verify(token)).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });
  });
});

it("restricts user administration by permission", () => {
  expect(permissions.USER).not.toContain("users:read");
  expect(permissions.MANAGER).toContain("users:read");
  expect(permissions.MANAGER).not.toContain("users:update");
  expect(permissions.ADMIN).toContain("users:delete");
});
