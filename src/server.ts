import "dotenv/config";
import { readFile } from "node:fs/promises";
import { createApp } from "./app.js";
import { envSchema } from "./config.js";
import { connectDatabase } from "./db.js";
import { createTokens } from "./security/jwt.js";
import { logJson } from "./middleware/errors.js";

async function start() {
  const env = envSchema.parse(process.env);
  const [privateKey, publicKey] = await Promise.all([
    readFile(env.JWT_PRIVATE_KEY_PATH, "utf8"),
    readFile(env.JWT_PUBLIC_KEY_PATH, "utf8"),
  ]);
  const tokens = await createTokens(privateKey, publicKey, env.ACCESS_TTL_SECONDS);
  const db = connectDatabase(env.DATABASE_URL);
  try {
    await db.$connect();
    const app = await createApp({
      db,
      tokens,
      origin: env.APP_ORIGIN,
      secureCookies: env.NODE_ENV === "production",
      sessionTtl: env.SESSION_TTL_SECONDS,
      accessTtl: env.ACCESS_TTL_SECONDS,
    });
    const server = app.listen(env.PORT, () => logJson({ event: "listening", port: env.PORT }));
    server.on("error", () => {
      logJson({ event: "listen_failed" });
      process.exitCode = 1;
      void db.$disconnect();
    });
    const shutdown = () => server.close(() => void db.$disconnect());
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  } catch (error) {
    await db.$disconnect();
    throw error;
  }
}
start().catch(() => {
  logJson({ event: "startup_failed" });
  process.exitCode = 1;
});
