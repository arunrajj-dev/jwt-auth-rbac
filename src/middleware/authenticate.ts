import type { Request, RequestHandler } from "express";
import { errors } from "jose";
import { ZodError } from "zod";
import type { PrismaClient } from "../generated/client.js";
import { ApiError, unauthorized } from "../errors.js";
import { publicUser } from "../auth/accounts.js";
import type { createTokens } from "../security/jwt.js";
import type { Prisma } from "../generated/client.js";

type Identity = Prisma.UserGetPayload<{ select: typeof publicUser }> & { sessionId: string };

declare module "express-serve-static-core" {
  interface Request {
    identity?: Identity;
    requestId: string;
  }
}

export function identity(req: Request): Identity {
  if (!req.identity) throw unauthorized("MISSING_TOKEN");
  return req.identity;
}

export function authenticate(
  db: PrismaClient,
  tokens: Awaited<ReturnType<typeof createTokens>>,
): RequestHandler {
  return async (req, _res, next) => {
    const header = req.get("authorization");
    if (!header) throw unauthorized("MISSING_TOKEN");
    const token = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(header)?.[1];
    if (!token) throw unauthorized();
    const claims = await tokens.verify(token).catch((error: unknown) => {
      if (error instanceof errors.JWTExpired) throw unauthorized("TOKEN_EXPIRED");
      if (error instanceof errors.JWSSignatureVerificationFailed)
        throw unauthorized("INVALID_SIGNATURE");
      if (error instanceof errors.JOSEError || error instanceof ZodError) throw unauthorized();
      throw error;
    });
    const session = await db.session.findUnique({
      where: { id: claims.sid, userId: claims.sub },
      include: { user: { select: { ...publicUser, tokenVersion: true } } },
    });
    if (!session) throw unauthorized("SESSION_REVOKED");
    const { tokenVersion, ...user } = session.user;
    if (!user.isActive) throw new ApiError(403, "ACCOUNT_DISABLED", "Access denied");
    if (session.revokedAt || session.expiresAt <= new Date() || tokenVersion !== claims.ver) {
      throw unauthorized("SESSION_REVOKED");
    }
    req.identity = { ...user, sessionId: session.id };
    next();
  };
}
