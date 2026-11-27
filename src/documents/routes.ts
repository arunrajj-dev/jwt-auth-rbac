import { Router, type RequestHandler } from "express";
import { z } from "zod";
import type { PrismaClient } from "../generated/client.js";
import { identity } from "../middleware/authenticate.js";
import { requirePermission } from "../middleware/authorize.js";
import { missing } from "../errors.js";

const input = z.strictObject({ title: z.string().trim().min(1).max(200) });
type Identity = ReturnType<typeof identity>;
const readable = (user: Identity) => (user.role === "USER" ? { ownerId: user.id } : {});
const writable = (user: Identity) => (user.role === "ADMIN" ? {} : { ownerId: user.id });

export function documentRoutes(db: PrismaClient, authenticate: RequestHandler) {
  const router = Router();
  router.use(authenticate);
  router.get("/", requirePermission("documents:read"), async (req, res) => {
    const data = await db.document.findMany({
      where: readable(identity(req)),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: 100,
    });
    res.json({ data });
  });
  router.post("/", requirePermission("documents:create"), async (req, res) => {
    const { title } = input.parse(req.body);
    const data = await db.document.create({ data: { title, ownerId: identity(req).id } });
    res.status(201).json({ data });
  });
  router.get("/:id", requirePermission("documents:read"), async (req, res) => {
    const id = z.uuid().parse(req.params.id);
    const data = await db.document.findUnique({ where: { id, ...readable(identity(req)) } });
    if (!data) throw missing();
    res.json({ data });
  });
  router.patch("/:id", requirePermission("documents:update"), async (req, res) => {
    const id = z.uuid().parse(req.params.id);
    const { title } = input.parse(req.body);
    const [data] = await db.document.updateManyAndReturn({
      where: { id, ...writable(identity(req)) },
      data: { title },
    });
    if (!data) throw missing();
    res.json({ data });
  });
  router.delete("/:id", requirePermission("documents:delete"), async (req, res) => {
    const id = z.uuid().parse(req.params.id);
    const { count } = await db.document.deleteMany({ where: { id, ...writable(identity(req)) } });
    if (!count) throw missing();
    res.sendStatus(204);
  });
  return router;
}
