import type { ErrorRequestHandler } from "express";
import { ZodError } from "zod";
import { ApiError } from "../errors.js";

export type Logger = (entry: Record<string, string | number>) => void;
export const logJson: Logger = (entry) => console.log(JSON.stringify(entry));

export function errorHandler(log: Logger): ErrorRequestHandler {
  return (error: unknown, req, res, next) => {
    if (res.headersSent) return next(error);
    let safe = new ApiError(500, "INTERNAL_ERROR", "Internal server error");
    if (error instanceof ApiError) safe = error;
    else if (error instanceof ZodError || error instanceof URIError) {
      safe = new ApiError(400, "VALIDATION_ERROR", "Invalid request input");
    } else if (typeof error === "object" && error && "type" in error) {
      if (error.type === "entity.parse.failed")
        safe = new ApiError(400, "INVALID_JSON", "Invalid JSON");
      if (error.type === "entity.too.large")
        safe = new ApiError(413, "PAYLOAD_TOO_LARGE", "Request body too large");
      if (error.type === "encoding.unsupported" || error.type === "charset.unsupported") {
        safe = new ApiError(415, "UNSUPPORTED_ENCODING", "Unsupported request encoding");
      }
    }
    log({ requestId: req.requestId, status: safe.status, event: safe.code });
    res
      .status(safe.status)
      .json({ error: { code: safe.code, message: safe.message, requestId: req.requestId } });
  };
}
