import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Prisma, PrismaClient, User } from "../generated/client.js";
import type { createTokens } from "../security/jwt.js";
import { hashPassword, verifyPassword } from "../security/password.js";
import { invalidCredentials, missing, unauthorized } from "../errors.js";

type TokenService = Awaited<ReturnType<typeof createTokens>>;
const hashToken = (value: string) => createHash("sha256").update(value).digest("hex");

// Serialize lifecycle changes for every session on this account.
async function lockUser(tx: Prisma.TransactionClient, id: string) {
  await tx.$queryRaw`SELECT id FROM "User" WHERE id = ${id}::uuid FOR UPDATE`;
}

function issueRefresh(sessionId: string, expiresAt: Date, tokenFamilyId = sessionId) {
  const value = randomBytes(32).toString("base64url");
  return { value, data: { sessionId, expiresAt, tokenFamilyId, tokenHash: hashToken(value) } };
}

async function revoke(tx: Prisma.TransactionClient, userId: string, sessionId?: string) {
  const scope = { userId, ...(sessionId ? { id: sessionId } : {}) };
  const revokedAt = new Date();
  const sessions = await tx.session.updateMany({
    where: { ...scope, revokedAt: null },
    data: { revokedAt },
  });
  await tx.refreshToken.updateMany({
    where: { session: scope, revokedAt: null },
    data: { revokedAt },
  });
  return sessions.count;
}

export function createSessions(db: PrismaClient, tokens: TokenService, ttl: number) {
  return {
    login(user: User, userAgent?: string) {
      return db.$transaction(async (tx) => {
        await lockUser(tx, user.id);
        const current = await tx.user.findUnique({ where: { id: user.id } });
        if (!current?.isActive || current.tokenVersion !== user.tokenVersion) {
          throw invalidCredentials();
        }
        const id = randomUUID();
        const expiresAt = new Date(Date.now() + ttl * 1000);
        const refresh = issueRefresh(id, expiresAt);
        await tx.session.create({
          data: {
            id,
            userId: user.id,
            expiresAt,
            userAgent,
            refreshTokens: {
              create: {
                expiresAt,
                tokenFamilyId: id,
                tokenHash: refresh.data.tokenHash,
              },
            },
          },
        });
        const accessToken = await tokens.sign(user.id, id, current.tokenVersion);
        return { accessToken, refresh: refresh.value, expiresAt };
      });
    },
    async rotate(value: string) {
      if (!/^[A-Za-z0-9_-]{43}$/.test(value)) throw unauthorized("INVALID_REFRESH");
      const tokenHash = hashToken(value);
      const lookup = await db.refreshToken.findUnique({
        where: { tokenHash },
        select: { session: { select: { userId: true } } },
      });
      if (!lookup) throw unauthorized("INVALID_REFRESH");
      const userId = lookup.session.userId;
      const result = await db.$transaction(
        async (tx) => {
          await lockUser(tx, userId);
          const previous = await tx.refreshToken.findUnique({
            where: { tokenHash },
            include: { session: { include: { user: true } } },
          });
          if (!previous) return { error: "INVALID_REFRESH" } as const;
          const { session } = previous;
          const now = new Date();
          if (!session.user.isActive) return { error: "ACCOUNT_DISABLED" } as const;
          if (session.revokedAt) return { error: "SESSION_REVOKED" } as const;
          if (session.expiresAt <= now || previous.expiresAt <= now) {
            return { error: "SESSION_EXPIRED" } as const;
          }
          if (previous.replacedByTokenId) {
            await revoke(tx, userId, session.id);
            return { error: "REFRESH_REUSED" } as const;
          }
          if (previous.revokedAt) return { error: "SESSION_REVOKED" } as const;
          const refresh = issueRefresh(session.id, session.expiresAt, previous.tokenFamilyId);
          await tx.refreshToken.update({
            where: { id: previous.id },
            data: { revokedAt: now },
          });
          const successor = await tx.refreshToken.create({
            data: refresh.data,
            select: { id: true },
          });
          await tx.refreshToken.update({
            where: { id: previous.id },
            data: { replacedByTokenId: successor.id },
          });
          await tx.session.update({ where: { id: session.id }, data: { lastUsedAt: now } });
          const accessToken = await tokens.sign(userId, session.id, session.user.tokenVersion);
          return { accessToken, refresh: refresh.value, expiresAt: session.expiresAt };
        },
        { isolationLevel: "ReadCommitted" },
      );
      // Report reuse only after PostgreSQL commits the revocation.
      if ("error" in result) throw unauthorized(result.error);
      return result;
    },
    list(userId: string) {
      return db.session.findMany({
        where: { userId, revokedAt: null, expiresAt: { gt: new Date() } },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        select: { id: true, createdAt: true, expiresAt: true, lastUsedAt: true, userAgent: true },
      });
    },
    async logout(userId: string, sessionId?: string) {
      await db.$transaction(async (tx) => {
        await lockUser(tx, userId);
        const count = await revoke(tx, userId, sessionId);
        if (sessionId && !count) throw missing();
      });
    },
    async changePassword(userId: string, currentPassword: string, newPassword: string) {
      const user = await db.user.findUnique({ where: { id: userId } });
      if (!user?.isActive || !(await verifyPassword(user.passwordHash, currentPassword))) {
        throw invalidCredentials();
      }
      const passwordHash = await hashPassword(newPassword);
      await db.$transaction(async (tx) => {
        await lockUser(tx, userId);
        const updated = await tx.user.updateMany({
          where: { id: userId, tokenVersion: user.tokenVersion, isActive: true },
          data: { passwordHash, tokenVersion: { increment: 1 } },
        });
        if (!updated.count) throw invalidCredentials();
        await revoke(tx, userId);
      });
    },
  };
}
