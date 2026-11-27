import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import { z } from "zod";
import { identity } from "../middleware/authenticate.js";
import { ApiError } from "../errors.js";
import type { PrismaClient } from "../generated/client.js";
import type { RequestHandler } from "express";
import type { Logger } from "../middleware/errors.js";
import type { refreshCookies } from "../security/cookies.js";
import { createCredentialVerifier, register } from "./accounts.js";
import { changePasswordInput, loginInput, registerInput } from "./schema.js";
import type { createSessions } from "./sessions.js";

export async function authRoutes(
  db: PrismaClient,
  authenticate: RequestHandler,
  sessions: ReturnType<typeof createSessions>,
  cookies: ReturnType<typeof refreshCookies>,
  log: Logger,
  accessTtl: number,
) {
  const router = Router();
  const verifyCredentials = await createCredentialVerifier(db);
  const limitLogin = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler: (_req, _res, next) =>
      next(new ApiError(429, "LOGIN_RATE_LIMIT", "Too many login attempts")),
  });
  const response = (accessToken: string) => ({
    accessToken,
    tokenType: "Bearer",
    expiresIn: accessTtl,
  });
  router.use((_req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });
  router.post("/register", async (req, res) => {
    const { email, password } = registerInput.parse(req.body);
    const user = await register(db, email, password);
    log({ event: "registered", requestId: req.requestId, userId: user.id });
    res.status(201).json({ data: user });
  });
  router.post("/login", limitLogin, cookies.protect, async (req, res) => {
    const { email, password } = loginInput.parse(req.body);
    const user = await verifyCredentials(email, password);
    const userAgent = req
      .get("user-agent")
      ?.replace(/[^\x20-\x7E]/g, "")
      .slice(0, 200);
    const issued = await sessions.login(user, userAgent);
    cookies.set(res, issued.refresh, issued.expiresAt);
    log({ event: "login_succeeded", requestId: req.requestId, userId: user.id });
    res.json({ data: response(issued.accessToken) });
  });
  router.post("/refresh", cookies.protect, async (req, res) => {
    const issued = await sessions.rotate(cookies.read(req));
    cookies.set(res, issued.refresh, issued.expiresAt);
    log({ event: "refresh_rotated", requestId: req.requestId });
    res.json({ data: response(issued.accessToken) });
  });
  router.post("/logout", authenticate, cookies.protect, async (req, res) => {
    const user = identity(req);
    await sessions.logout(user.id, user.sessionId);
    cookies.clear(res);
    log({ event: "session_revoked", requestId: req.requestId, userId: user.id });
    res.sendStatus(204);
  });
  router.post("/logout-all", authenticate, cookies.protect, async (req, res) => {
    const { id } = identity(req);
    await sessions.logout(id);
    cookies.clear(res);
    log({ event: "all_sessions_revoked", requestId: req.requestId, userId: id });
    res.sendStatus(204);
  });
  router.post("/password", authenticate, cookies.protect, async (req, res) => {
    const { currentPassword, newPassword } = changePasswordInput.parse(req.body);
    const { id } = identity(req);
    await sessions.changePassword(id, currentPassword, newPassword);
    cookies.clear(res);
    log({ event: "password_changed", requestId: req.requestId, userId: id });
    res.sendStatus(204);
  });
  router.get("/me", authenticate, (req, res) => res.json({ data: identity(req) }));
  router.get("/sessions", authenticate, async (req, res) => {
    res.json({ data: await sessions.list(identity(req).id) });
  });
  router.delete("/sessions/:id", authenticate, cookies.protect, async (req, res) => {
    const id = z.uuid().parse(req.params.id);
    const user = identity(req);
    await sessions.logout(user.id, id);
    if (id === user.sessionId) cookies.clear(res);
    log({ event: "session_revoked", requestId: req.requestId, userId: user.id });
    res.sendStatus(204);
  });
  return router;
}
