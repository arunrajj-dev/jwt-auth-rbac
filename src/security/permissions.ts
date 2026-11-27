import type { Role } from "../generated/client.js";

const documents = [
  "documents:create",
  "documents:read",
  "documents:update",
  "documents:delete",
] as const;
export type Permission =
  (typeof documents)[number] | "users:read" | "users:update" | "users:delete";

export const permissions: Readonly<Record<Role, readonly Permission[]>> = {
  ADMIN: [...documents, "users:read", "users:update", "users:delete"],
  MANAGER: [...documents, "users:read"],
  USER: documents,
};
