import { z } from "zod";

export const email = z.string().trim().toLowerCase().max(254).pipe(z.email());
export const password = z.string().min(15).max(128);
export const loginInput = z.strictObject({
  email,
  password: z.string().min(1).max(128),
});
export const registerInput = loginInput.extend({ password });
export const changePasswordInput = z.strictObject({
  currentPassword: loginInput.shape.password,
  newPassword: password,
});
