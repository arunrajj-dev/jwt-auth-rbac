import { Router, type RequestHandler } from "express";
import { z } from "zod";
import { Role, type PrismaClient } from "../generated/client.js";
import { publicUser } from "../auth/accounts.js";
import { requirePermission, requireRole } from "../middleware/authorize.js";
import { missing } from "../errors.js";

const roleInput = z.strictObject({ role: z.enum(Role) });

export function userRoutes(db: PrismaClient, authenticate: RequestHandler) {
  const router = Router();
  router.use(authenticate);
  router.get("/", requirePermission("users:read"), async (_req, res) => {
    const data = await db.user.findMany({
      select: publicUser,
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: 100,
    });
    res.json({ data });
  });
  router.patch(
    "/:id/role",
    requireRole("ADMIN"),
    requirePermission("users:update"),
    async (req, res) => {
      const id = z.uuid().parse(req.params.id);
      const { role } = roleInput.parse(req.body);
      const [user] = await db.user.updateManyAndReturn({
        where: { id },
        data: { role },
        select: publicUser,
      });
      if (!user) throw missing();
      res.json({ data: user });
    },
  );
  return router;
}
