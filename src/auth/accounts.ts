import { Prisma, type PrismaClient } from "../generated/client.js";
import { hashPassword, verifyPassword } from "../security/password.js";
import { ApiError, invalidCredentials } from "../errors.js";
import { randomBytes } from "node:crypto";

export const publicUser = {
  id: true,
  email: true,
  role: true,
  isActive: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.UserSelect;

export async function register(db: PrismaClient, email: string, password: string) {
  const passwordHash = await hashPassword(password);
  try {
    return await db.user.create({
      data: { email, passwordHash, role: "USER" },
      select: publicUser,
    });
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
      throw new ApiError(409, "EMAIL_IN_USE", "Email is already registered");
    }
    throw error;
  }
}

export async function createCredentialVerifier(db: PrismaClient) {
  const dummyHash = await hashPassword(randomBytes(32).toString("base64url"));
  return async (email: string, password: string) => {
    const user = await db.user.findUnique({ where: { email } });
    const valid = await verifyPassword(user?.passwordHash ?? dummyHash, password);
    if (!user?.isActive || !valid) throw invalidCredentials();
    return user;
  };
}
