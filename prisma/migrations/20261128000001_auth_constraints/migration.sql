-- Prisma does not represent CHECK or partial uniqueness in the data model.
ALTER TABLE "User" ADD CONSTRAINT "User_email_normalized"
  CHECK ("email" = lower(btrim("email")));

CREATE UNIQUE INDEX "RefreshToken_one_active_per_session"
  ON "RefreshToken" ("sessionId")
  WHERE "revokedAt" IS NULL;
