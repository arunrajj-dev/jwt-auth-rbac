import "dotenv/config";
import { connectDatabase } from "../src/db.js";
import { email, password } from "../src/auth/schema.js";
import { hashPassword } from "../src/security/password.js";
import { Role } from "../src/generated/client.js";
import { z } from "zod";

const input = z
  .object({
    DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
    SEED_EMAIL: email,
    SEED_PASSWORD: password,
    SEED_ROLE: z.enum(Role),
  })
  .safeParse(process.env);
if (!input.success || process.env.NODE_ENV === "production") {
  console.error(
    "Set DATABASE_URL, SEED_EMAIL, SEED_PASSWORD and SEED_ROLE in a development environment.",
  );
  process.exit(1);
}
const db = connectDatabase(input.data.DATABASE_URL);
try {
  await db.user.create({
    data: {
      email: input.data.SEED_EMAIL,
      passwordHash: await hashPassword(input.data.SEED_PASSWORD),
      role: input.data.SEED_ROLE,
    },
  });
  console.log("Created development user.");
} catch {
  console.error("Unable to create development user. Confirm the database and email availability.");
  process.exitCode = 1;
} finally {
  await db.$disconnect();
}
