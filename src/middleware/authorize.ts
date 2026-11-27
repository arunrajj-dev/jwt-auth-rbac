import type { RequestHandler } from "express";
import type { Role } from "../generated/client.js";
import { forbidden } from "../errors.js";
import { identity } from "./authenticate.js";
import { permissions, type Permission } from "../security/permissions.js";

export function requireRole(...roles: Role[]): RequestHandler {
  return (req, _res, next) => {
    if (!roles.includes(identity(req).role)) throw forbidden();
    next();
  };
}

export function requirePermission(permission: Permission): RequestHandler {
  return (req, _res, next) => {
    if (!permissions[identity(req).role]?.includes(permission)) throw forbidden();
    next();
  };
}
