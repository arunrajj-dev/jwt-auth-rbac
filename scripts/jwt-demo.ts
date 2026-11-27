import { randomUUID } from "node:crypto";
import { decodeJwt, decodeProtectedHeader, exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import { createTokens } from "../src/security/jwt.js";

const { privateKey, publicKey } = await generateKeyPair("Ed25519", { extractable: true });
const tokens = await createTokens(await exportPKCS8(privateKey), await exportSPKI(publicKey), 900);
const token = await tokens.sign(randomUUID(), randomUUID(), 0, 1);
console.log("Decoded header", decodeProtectedHeader(token));
console.log("Decoded payload of a synthetic expired JWT", decodeJwt(token));
try {
  await tokens.verify(token);
} catch (error) {
  console.log("Verification rejected the expired token", (error as Error).name);
}
console.log(
  "Verified current JWT with synthetic IDs",
  await tokens.verify(await tokens.sign(randomUUID(), randomUUID(), 0)),
);
