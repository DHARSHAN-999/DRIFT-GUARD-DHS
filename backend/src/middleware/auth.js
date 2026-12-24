import jwt from "jsonwebtoken";
import { config } from "../config/env.js";
import { AppError } from "../utils/errors.js";
export function authenticate(req, res, next) {
  const token = req.headers.authorization?.startsWith("Bearer ")
    ? req.headers.authorization.slice(7) : null;
  if (!token) return next(new AppError("Authentication required.", 401));
  try { req.user = jwt.verify(token, config.jwtSecret); next(); }
  catch { next(new AppError("Session is invalid or expired. Please sign in again.", 401)); }
}
export function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") return next(new AppError("Administrator access required.", 403));
  next();
}
