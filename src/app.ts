import { randomUUID } from "node:crypto";
import express from "express";
import helmet from "helmet";
import cors from "cors";
import cookieParser from "cookie-parser";
import type { PrismaClient } from "./generated/client.js";
import type { createTokens } from "./security/jwt.js";
import { refreshCookies } from "./security/cookies.js";
import { createSessions } from "./auth/sessions.js";
import { authenticate } from "./middleware/authenticate.js";
import { errorHandler, logJson, type Logger } from "./middleware/errors.js";
import { authRoutes } from "./auth/routes.js";
import { userRoutes } from "./users/routes.js";
import { documentRoutes } from "./documents/routes.js";
import { missing } from "./errors.js";

export interface AppOptions {
  db: PrismaClient;
  tokens: Awaited<ReturnType<typeof createTokens>>;
  origin: string;
  secureCookies: boolean;
  sessionTtl: number;
  accessTtl: number;
  log?: Logger;
}

export async function createApp({
  db,
  tokens,
  origin,
  secureCookies,
  sessionTtl,
  accessTtl,
  log = logJson,
}: AppOptions) {
  const app = express();
  const auth = authenticate(db, tokens);
  const sessions = createSessions(db, tokens, sessionTtl);
  const cookies = refreshCookies(secureCookies, origin);
  app.disable("x-powered-by");
  app.use((req, res, next) => {
    req.requestId = randomUUID();
    res.set("X-Request-Id", req.requestId);
    next();
  });
  app.use(helmet());
  app.use(
    cors({
      origin: (requestOrigin, callback) => callback(null, requestOrigin === origin),
      credentials: true,
      methods: ["GET", "POST", "PATCH", "DELETE"],
      allowedHeaders: ["Content-Type", "Authorization", "X-CSRF-Protection"],
      exposedHeaders: ["X-Request-Id"],
    }),
  );
  app.use(express.json({ limit: "16kb", inflate: false }));
  app.use(cookieParser());
  app.get("/health", (_req, res) => res.json({ data: { status: "ok" } }));
  app.use("/api", (_req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });
  app.use("/api/auth", await authRoutes(db, auth, sessions, cookies, log, accessTtl));
  app.use("/api/admin/users", userRoutes(db, auth));
  app.use("/api/documents", documentRoutes(db, auth));
  app.use((_req, _res, next) => next(missing()));
  app.use(errorHandler(log));
  return app;
}

