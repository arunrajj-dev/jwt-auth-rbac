import type { Request, RequestHandler, Response } from "express";
import { ApiError, unauthorized } from "../errors.js";

export function refreshCookies(secure: boolean, origin: string) {
  const name = secure ? "__Host-refresh" : "refresh";
  const options = { httpOnly: true, secure, sameSite: "strict", path: "/" } as const;
  const protect: RequestHandler = (req, _res, next) => {
    if (req.get("origin") !== origin || req.get("x-csrf-protection") !== "1") {
      throw new ApiError(403, "CSRF_REJECTED", "Origin or CSRF header rejected");
    }
    next();
  };
  return {
    protect,
    read(req: Request) {
      const value: unknown = req.cookies?.[name];
      if (typeof value !== "string") throw unauthorized("MISSING_REFRESH");
      return value;
    },
    set(res: Response, value: string, expires: Date) {
      res.cookie(name, value, { ...options, expires });
    },
    clear(res: Response) {
      res.clearCookie(name, options);
    },
  };
}
