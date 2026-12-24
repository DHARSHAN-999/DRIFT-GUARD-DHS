import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { pool } from "../config/db.js";
import { config } from "../config/env.js";
import { AppError } from "../utils/errors.js";

export async function register(req, res) {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (name.length < 2 || name.length > 80) throw new AppError("Name must be 2–80 characters.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new AppError("Enter a valid email address.");
  if (password.length < 10 || password.length > 72) throw new AppError("Password must be 10–72 characters.");
  const [count] = await pool.query("SELECT COUNT(*) AS total FROM users");
  const role = count[0].total === 0 ? "admin" : "analyst";
  const hash = await bcrypt.hash(password, 12);
  try {
    const [result] = await pool.execute("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)",
      [name,email,hash,role]);
    res.status(201).json({ success: true, message: "Account created.", user: { id: result.insertId, name,email,role } });
  } catch (e) { if (e.code === "ER_DUP_ENTRY") throw new AppError("An account with this email already exists.", 409); throw e; }
}
export async function login(req, res) {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const [rows] = await pool.execute("SELECT id,name,email,password_hash,role FROM users WHERE email=? AND is_active=1", [email]);
  if (!rows.length || !(await bcrypt.compare(password, rows[0].password_hash)))
    throw new AppError("Invalid email or password.", 401);
  const user = rows[0];
  const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, config.jwtSecret, { expiresIn: config.jwtExpiresIn });
  res.json({ success: true, token, user: { id:user.id,name:user.name,email:user.email,role:user.role } });
}
export async function me(req,res) {
  const [rows] = await pool.execute("SELECT id,name,email,role,created_at FROM users WHERE id=?", [req.user.id]);
  if (!rows.length) throw new AppError("Account not found.",404);
  res.json({ success:true,user:rows[0] });
}
export async function updateProfile(req,res) {
  const name = String(req.body.name || "").trim();
  if (name.length < 2 || name.length > 80) throw new AppError("Name must be 2–80 characters.");
  await pool.execute("UPDATE users SET name=? WHERE id=?", [name,req.user.id]);
  res.json({success:true,message:"Profile updated."});
}
