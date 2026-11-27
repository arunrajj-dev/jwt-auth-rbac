export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export const unauthorized = (code = "INVALID_TOKEN") =>
  new ApiError(401, code, "Authentication required");
export const forbidden = () => new ApiError(403, "FORBIDDEN", "Access denied");
export const missing = () => new ApiError(404, "NOT_FOUND", "Resource not found");
export const invalidCredentials = () =>
  new ApiError(401, "INVALID_CREDENTIALS", "Invalid email or password");
