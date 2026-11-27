import { randomUUID } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import { Client } from "pg";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../src/generated/client.js";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { createTokens } from "../src/security/jwt.js";

const origin = "https://app.example.test";
const headers = { Origin: origin, "X-CSRF-Protection": "1" };
const password = "a long integration password";
const schema = "test_" + randomUUID().replaceAll("-", "");
let db: PrismaClient;
let control: Client | undefined;
let createdSchema = false;
let api: ReturnType<typeof request>;
let tokens: Awaited<ReturnType<typeof createTokens>>;
let privatePem: string;
let publicPem: string;
const logs: Record<string, string | number>[] = [];
const options = { origin, secureCookies: true, sessionTtl: 3600, accessTtl: 900 };

beforeAll(async () => {
  const target = process.env.TEST_DATABASE_URL;
  if (!target) throw new Error("Set TEST_DATABASE_URL to a dedicated local jwt_auth_test database");
  const url = new URL(target);
  if (
    !["postgres:", "postgresql:"].includes(url.protocol) ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.pathname !== "/jwt_auth_test" ||
    url.search ||
    url.hash
  ) {
    throw new Error("TEST_DATABASE_URL must be a dedicated local jwt_auth_test database URL");
  }
  control = new Client({ connectionString: target });
  await control.connect();
  await control.query(`CREATE SCHEMA "${schema}"`);
  createdSchema = true;
  await control.query(`SET search_path TO "${schema}"`);
  const migrations = new URL("../prisma/migrations/", import.meta.url);
  const entries = await readdir(migrations, { withFileTypes: true });
  for (const name of entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()) {
    await control.query(await readFile(new URL(name + "/migration.sql", migrations), "utf8"));
  }
  db = new PrismaClient({
    adapter: new PrismaPg(
      { connectionString: target, options: `-c search_path=${schema}` },
      { schema },
    ),
  });
  const keyPair = await generateKeyPair("Ed25519", { extractable: true });
  privatePem = await exportPKCS8(keyPair.privateKey);
  publicPem = await exportSPKI(keyPair.publicKey);
  tokens = await createTokens(privatePem, publicPem, 900);
});

beforeEach(async () => {
  api = request(await createApp({ db, tokens, ...options, log: (entry) => logs.push(entry) }));
});

afterAll(async () => {
  try {
    await db?.$disconnect();
    if (createdSchema) await control?.query(`DROP SCHEMA "${schema}" CASCADE`);
  } finally {
    await control?.end();
  }
});

function cookie(response: request.Response) {
  const cookies = response.headers["set-cookie"] as unknown as string[];
  return cookies[0].split(";")[0];
}

const auth = (token: string) => ({ Authorization: `Bearer ${token}`, ...headers });
const refresh = (value: string) => api.post("/api/auth/refresh").set(headers).set("Cookie", value);
const login = (email: string) => api.post("/api/auth/login").set(headers).send({ email, password });

async function account(name: string, role: "USER" | "ADMIN" | "MANAGER" = "USER") {
  const email = `${name}@example.test`;
  const registration = await api.post("/api/auth/register").send({ email, password }).expect(201);
  const id: string = registration.body.data.id;
  if (role !== "USER") await db.user.update({ where: { id }, data: { role } });
  const session = await login(email).expect(200);
  const access: string = session.body.data.accessToken;
  const { sid } = await tokens.verify(access);
  return { id, email, access, sid, refresh: cookie(session), session };
}

describe("registration and login", () => {
  it("normalizes emails and returns a safe user record", async () => {
    const response = await api
      .post("/api/auth/register")
      .send({ email: "  Normalized@EXAMPLE.TEST ", password })
      .expect(201);
    expect(response.body.data).toMatchObject({ email: "normalized@example.test", role: "USER" });
    expect(response.body.data).not.toHaveProperty("passwordHash");
    const stored = await db.user.findUniqueOrThrow({ where: { id: response.body.data.id } });
    expect(stored.passwordHash).toMatch(/^\$argon2id\$/);
    await api
      .post("/api/auth/register")
      .send({ email: "normalized@example.test", password })
      .expect(409);
  });

  it("rejects client-supplied roles and short passwords", async () => {
    await api
      .post("/api/auth/register")
      .send({ email: "input@example.test", password, role: "ADMIN" })
      .expect(400);
    await api
      .post("/api/auth/register")
      .send({ email: "input@example.test", password: "short" })
      .expect(400);
  });

  it("uses the same generic login error for both failure cases", async () => {
    await account("credential");
    const wrong = await api
      .post("/api/auth/login")
      .set(headers)
      .send({ email: "credential@example.test", password: "wrong" })
      .expect(401);
    const unknown = await login("missing@example.test").expect(401);
    expect(wrong.body.error).toMatchObject({
      code: unknown.body.error.code,
      message: unknown.body.error.message,
    });
  });

  it("issues a secure cookie and keeps credentials out of structured logs", async () => {
    const user = await account("cookies");
    expect(user.session.headers["set-cookie"][0]).toMatch(
      /^__Host-refresh=.*; Path=\/; Expires=.*; HttpOnly; Secure; SameSite=Strict$/,
    );
    expect(user.session.headers["cache-control"]).toBe("no-store");
    const { passwordHash } = await db.user.findUniqueOrThrow({ where: { id: user.id } });
    const serialized = JSON.stringify(logs);
    for (const secret of [password, passwordHash, user.access, user.refresh.split("=")[1]]) {
      expect(serialized).not.toContain(secret);
    }
    expect(logs).toContainEqual({
      event: "login_succeeded",
      requestId: user.session.headers["x-request-id"],
      userId: user.id,
    });
  });
});

describe("authentication and authorization", () => {
  it("requires a well-formed Bearer token and authenticates valid tokens", async () => {
    await api.get("/api/auth/me").expect(401);
    await api.get("/api/auth/me").set(auth("malformed")).expect(401);
    const user = await account("bearer");
    const me = await api.get("/api/auth/me").set(auth(user.access)).expect(200);
    expect(me.body.data).toMatchObject({ id: user.id, sessionId: user.sid, role: "USER" });
  });

  it("rejects expired tokens and signatures from another signing key", async () => {
    const user = await account("token-errors");
    const expired = await tokens.sign(user.id, user.sid, 0, 1);
    const expiredResponse = await api.get("/api/auth/me").set(auth(expired)).expect(401);
    expect(expiredResponse.body.error.code).toBe("TOKEN_EXPIRED");
    const keys = await generateKeyPair("Ed25519", { extractable: true });
    const other = await createTokens(
      await exportPKCS8(keys.privateKey),
      await exportSPKI(keys.publicKey),
      900,
    );
    const bad = await api
      .get("/api/auth/me")
      .set(auth(await other.sign(user.id, user.sid, 0)))
      .expect(401);
    expect(bad.body.error.code).toBe("INVALID_SIGNATURE");
  });

  it("enforces role checks and reads current roles using an existing JWT", async () => {
    const user = await account("role-user");
    const manager = await account("role-manager", "MANAGER");
    const admin = await account("role-admin", "ADMIN");
    const route = `/api/admin/users/${user.id}/role`;
    await api.get("/api/admin/users").set(auth(user.access)).expect(403);
    await api.get("/api/admin/users").set(auth(manager.access)).expect(200);
    await api.patch(route).set(auth(manager.access)).send({ role: "ADMIN" }).expect(403);
    await api.patch(route).set(auth(admin.access)).send({ role: "MANAGER" }).expect(200);
    await api.get("/api/admin/users").set(auth(user.access)).expect(200);
    await api.patch(route).set(auth(admin.access)).send({ role: "USER" }).expect(200);
    await api.get("/api/admin/users").set(auth(user.access)).expect(403);
  });

  it("applies ownership to document reads, lists, changes, and deletes", async () => {
    const owner = await account("document-owner");
    const outsider = await account("document-outsider");
    const manager = await account("document-manager", "MANAGER");
    const admin = await account("document-admin", "ADMIN");
    await api
      .post("/api/documents")
      .set(auth(outsider.access))
      .send({ title: "Invalid", ownerId: owner.id })
      .expect(400);
    const created = await api
      .post("/api/documents")
      .set(auth(owner.access))
      .send({ title: "Owned" })
      .expect(201);
    expect(created.body.data.ownerId).toBe(owner.id);
    const route = `/api/documents/${created.body.data.id}`;
    expect(
      (await api.get("/api/documents").set(auth(outsider.access)).expect(200)).body.data,
    ).toEqual([]);
    await api.get(route).set(auth(outsider.access)).expect(404);
    await api.patch(route).set(auth(outsider.access)).send({ title: "Denied" }).expect(404);
    await api.delete(route).set(auth(outsider.access)).expect(404);
    await api.get(route).set(auth(manager.access)).expect(200);
    await api.delete(route).set(auth(manager.access)).expect(404);
    await api.patch(route).set(auth(owner.access)).send({ title: "Changed" }).expect(200);
    await api.patch(route).set(auth(admin.access)).send({ title: "Reviewed" }).expect(200);
    await api.delete(route).set(auth(admin.access)).expect(204);
    await api.get(route).set(auth(owner.access)).expect(404);
  });

  it("rejects disabled accounts on login, refresh, and protected routes", async () => {
    const user = await account("disabled");
    await db.user.update({ where: { id: user.id }, data: { isActive: false } });
    await login(user.email).expect(401);
    await refresh(user.refresh).expect(401);
    await api.get("/api/auth/me").set(auth(user.access)).expect(403);
  });
});

describe("session lifecycle", () => {
  it("enforces one active refresh credential per session in PostgreSQL", async () => {
    const user = await account("single-active");
    const existing = await db.refreshToken.findFirstOrThrow({ where: { sessionId: user.sid } });
    await expect(
      db.refreshToken.create({
        data: {
          sessionId: user.sid,
          expiresAt: existing.expiresAt,
          tokenFamilyId: existing.tokenFamilyId,
          tokenHash: "0".repeat(64),
        },
      }),
    ).rejects.toMatchObject({ code: "P2002" });
  });

  it("rotates a refresh token and revokes only its session on reuse", async () => {
    const user = await account("rotation");
    const other = await login(user.email).expect(200);
    const rotated = await refresh(user.refresh).expect(200);
    expect(cookie(rotated)).not.toBe(user.refresh);
    const stored = await db.refreshToken.findMany({ where: { sessionId: user.sid } });
    expect(stored).toHaveLength(2);
    expect(stored.every(({ tokenHash }) => /^[a-f0-9]{64}$/.test(tokenHash))).toBe(true);
    const replay = await refresh(user.refresh).expect(401);
    expect(replay.body.error.code).toBe("REFRESH_REUSED");
    await refresh(cookie(rotated)).expect(401);
    await api.get("/api/auth/me").set(auth(rotated.body.data.accessToken)).expect(401);
    await refresh(cookie(other)).expect(200);
  });

  it("allows one successor under concurrent refresh and revokes it on reuse", async () => {
    const user = await account("concurrent");
    const responses = await Promise.all([refresh(user.refresh), refresh(user.refresh)]);
    expect(responses.map(({ status }) => status).sort()).toEqual([200, 401]);
    expect(responses.find(({ status }) => status === 401)?.body.error.code).toBe("REFRESH_REUSED");
    const winner = responses.find(({ status }) => status === 200);
    if (!winner) throw new Error("Expected one rotation response");
    expect(await db.refreshToken.count({ where: { sessionId: user.sid } })).toBe(2);
    expect(await db.refreshToken.count({ where: { sessionId: user.sid, revokedAt: null } })).toBe(
      0,
    );
    await refresh(cookie(winner)).expect(401);
  });

  it("rolls back all rotation writes when signing fails and permits a retry", async () => {
    const user = await account("rollback");
    const broken = request(
      await createApp({
        ...options,
        db,
        log: (entry) => logs.push(entry),
        tokens: {
          ...tokens,
          sign: async () => {
            throw new Error("private-internal-details");
          },
        },
      }),
    );
    const result = await broken
      .post("/api/auth/refresh")
      .set(headers)
      .set("Cookie", user.refresh)
      .expect(500);
    expect(result.body).toEqual({
      error: {
        code: "INTERNAL_ERROR",
        message: "Internal server error",
        requestId: result.headers["x-request-id"],
      },
    });
    expect(JSON.stringify(logs)).not.toContain("private-internal-details");
    const [original] = await db.refreshToken.findMany({ where: { sessionId: user.sid } });
    expect(original).toMatchObject({ revokedAt: null, replacedByTokenId: null });
    expect(await db.refreshToken.count({ where: { sessionId: user.sid } })).toBe(1);
    await refresh(user.refresh).expect(200);
  });

  it("rejects an expired session", async () => {
    const user = await account("session-expired");
    await db.session.update({ where: { id: user.sid }, data: { expiresAt: new Date(1) } });
    await refresh(user.refresh).expect(401);
    await api.get("/api/auth/me").set(auth(user.access)).expect(401);
  });

  it("lists only owned sessions and allows targeted revocation", async () => {
    const user = await account("session-owner");
    const outsider = await account("session-outsider");
    const other = await login(user.email).expect(200);
    const { sid } = await tokens.verify(other.body.data.accessToken);
    const list = await api.get("/api/auth/sessions").set(auth(user.access)).expect(200);
    expect(list.body.data.map(({ id }: { id: string }) => id).sort()).toEqual(
      [sid, user.sid].sort(),
    );
    await api.delete(`/api/auth/sessions/${outsider.sid}`).set(auth(user.access)).expect(404);
    await api.delete(`/api/auth/sessions/${sid}`).set(auth(user.access)).expect(204);
    await refresh(cookie(other)).expect(401);
    await api.get("/api/auth/me").set(auth(user.access)).expect(200);
  });

  it("logs out the current session and clears its cookie", async () => {
    const user = await account("logout");
    const response = await api.post("/api/auth/logout").set(auth(user.access)).expect(204);
    expect(cookie(response)).toBe("__Host-refresh=");
    await refresh(user.refresh).expect(401);
    await api.get("/api/auth/me").set(auth(user.access)).expect(401);
  });

  it("logs out all sessions for the same account", async () => {
    const user = await account("logout-all");
    const other = await login(user.email).expect(200);
    await api.post("/api/auth/logout-all").set(auth(user.access)).expect(204);
    await refresh(user.refresh).expect(401);
    await refresh(cookie(other)).expect(401);
    await api.get("/api/auth/me").set(auth(other.body.data.accessToken)).expect(401);
  });

  it("revokes every session and requires the new password after a password change", async () => {
    const user = await account("password-change");
    const other = await login(user.email).expect(200);
    const newPassword = "an updated test password";
    await api
      .post("/api/auth/password")
      .set(auth(user.access))
      .send({ currentPassword: password, newPassword })
      .expect(204);
    await refresh(user.refresh).expect(401);
    await api.get("/api/auth/me").set(auth(other.body.data.accessToken)).expect(401);
    await login(user.email).expect(401);
    await api
      .post("/api/auth/login")
      .set(headers)
      .send({ email: user.email, password: newPassword })
      .expect(200);
  });
});

describe("HTTP hardening", () => {
  it("rejects missing CSRF headers and unapproved origins", async () => {
    const rejected = await api.post("/api/auth/refresh").set("Origin", origin).expect(403);
    expect(rejected.body.error.code).toBe("CSRF_REJECTED");
    const unauthorized = await api
      .post("/api/auth/refresh")
      .set({ ...headers, Origin: "https://other.example.test" })
      .expect(403);
    expect(unauthorized.headers["access-control-allow-origin"]).toBeUndefined();
    await api.post("/api/auth/login").set("Origin", origin).expect(403);
    const user = await account("csrf");
    await api.post("/api/auth/logout").set("Authorization", `Bearer ${user.access}`).expect(403);
    await refresh(user.refresh).expect(200);
  });

  it("limits repeated login attempts per client IP", async () => {
    const separate = request(await createApp({ ...options, db, tokens }));
    for (let index = 0; index < 10; index++) {
      await separate
        .post("/api/auth/login")
        .set(headers)
        .send({ email: "rate@example.test", password })
        .expect(401);
    }
    const limited = await separate.post("/api/auth/login").set(headers).expect(429);
    expect(limited.body.error.code).toBe("LOGIN_RATE_LIMIT");
    expect(limited.headers["retry-after"]).toBeDefined();
  });

  it("returns safe JSON on malformed input and includes security headers", async () => {
    const result = await api
      .post("/api/auth/register")
      .set("Content-Type", "application/json")
      .send("{unknown-sensitive-data")
      .expect(400);
    expect(result.body.error.code).toBe("INVALID_JSON");
    expect(result.headers["x-content-type-options"]).toBe("nosniff");
    expect(JSON.stringify(result.body)).not.toContain("unknown-sensitive-data");
  });
});
