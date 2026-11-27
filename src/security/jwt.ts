import { randomUUID } from "node:crypto";
import { importPKCS8, importSPKI, jwtVerify, SignJWT } from "jose";
import { z } from "zod";

const algorithm = "Ed25519";
const issuer = "jwt-auth-rbac";
const audience = "jwt-auth-rbac-api";
const claims = z.object({
  sub: z.uuid(),
  sid: z.uuid(),
  jti: z.uuid(),
  ver: z.int().nonnegative(),
});

export async function createTokens(privatePem: string, publicPem: string, ttl: number) {
  const privateKey = await importPKCS8(privatePem, algorithm);
  const publicKey = await importSPKI(publicPem, algorithm);
  const tokens = {
    sign(userId: string, sessionId: string, version: number, now = Math.floor(Date.now() / 1000)) {
      return new SignJWT({ sid: sessionId, ver: version })
        .setProtectedHeader({ alg: algorithm, typ: "at+jwt" })
        .setIssuer(issuer)
        .setAudience(audience)
        .setSubject(userId)
        .setJti(randomUUID())
        .setIssuedAt(now)
        .setExpirationTime(now + ttl)
        .sign(privateKey);
    },
    async verify(token: string) {
      const { payload } = await jwtVerify(token, publicKey, {
        algorithms: [algorithm],
        issuer,
        audience,
        typ: "at+jwt",
        requiredClaims: ["iat", "exp"],
        maxTokenAge: ttl,
      });
      return claims.parse(payload);
    },
  };
  await tokens.verify(await tokens.sign(randomUUID(), randomUUID(), 0));
  return tokens;
}
