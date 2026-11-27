import "dotenv/config";
import { generateKeyPairSync } from "node:crypto";
import { open } from "node:fs/promises";

const privatePath = process.env.JWT_PRIVATE_KEY_PATH ?? "./jwt-private.pem";
const publicPath = process.env.JWT_PUBLIC_KEY_PATH ?? "./jwt-public.pem";
const keys = generateKeyPairSync("ed25519", {
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
});
const privateFile = await open(privatePath, "wx", 0o600);
try {
  const publicFile = await open(publicPath, "wx", 0o644);
  try {
    await privateFile.writeFile(keys.privateKey);
    await publicFile.writeFile(keys.publicKey);
  } finally {
    await publicFile.close();
  }
} finally {
  await privateFile.close();
}
console.log("Generated an Ed25519 signing key pair.");
