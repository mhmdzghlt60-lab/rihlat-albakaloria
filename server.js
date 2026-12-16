const express = require("express");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

if (!JWT_SECRET || !DATABASE_URL) {
  console.error("Missing required environment variables: JWT_SECRET and DATABASE_URL");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 }));

async function initDb() {
  const fs = require("fs");
  const schema = fs.readFileSync(path.join(__dirname, "db", "schema.sql"), "utf8");
  await pool.query(schema);

  const email = String(process.env.OWNER_EMAIL || "").trim().toLowerCase();
  const password = String(process.env.OWNER_PASSWORD || "");
  if (!email || !password) {
    console.warn("OWNER_EMAIL or OWNER_PASSWORD not set. Owner account was not seeded.");
    return;
  }
  if (password.length < 12) throw new Error("OWNER_PASSWORD must be at least 12 characters.");
  const existing = await pool.query("SELECT id FROM users WHERE email=$1", [email]);
  if (existing.rowCount === 0) {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'owner')",
      ["مالك المنصة", email, hash]
    );
    console.log("Initial owner account created.");
  }
}

function signToken(user) {
  return jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "7d" });
}

async function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) return res.status(401).json({ error: "سجّل الدخول أولاً." });
    const payload = jwt.verify(token, JWT_SECRET);
    const result = await pool.query(
      "SELECT id,name,email,role,permissions,active FROM users WHERE id=$1",
      [payload.id]
    );
    if (!result.rowCount || !result.rows[0].active) {
      return res.status(401).json({ error: "الحساب غير متاح." });
    }
    req.user = result.rows[0];
    next();
  } catch {
    return res.status(401).json({ error: "انتهت الجلسة أو أن رمز الدخول غير صالح." });
  }
}

function ownerOnly(req, res, next) {
  if (req.user.role !== "owner") return res.status(403).json({ error: "هذه الصلاحية للمالك فقط." });
  next();
}

function can(permission) {
  return (req, res, next) => {
    if (["owner", "admin"].includes(req.user.role)) return next();
    if (req.user.role === "moderator" && req.user.permissions?.[permission] === true) return next();
    return res.status(403).json({ error: "ليس لديك الصلاحية المطلوبة." });
  };
}

async function logAction(actorId, action, targetId = null, details = {}) {
  await pool.query(
    "INSERT INTO audit_logs(actor_id,action,target_id,details) VALUES($1,$2,$3,$4)",
    [actorId, action, targetId, JSON.stringify(details)]
  );
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, app: "رحلة البكالوريا" });
  } catch {
    res.status(503).json({ ok: false });
  }
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 10) {
      return res.status(400).json({ error: "أدخل اسمًا صحيحًا وبريدًا صالحًا وكلمة مرور 10 أحرف على الأقل." });
    }
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'student') RETURNING id,name,email,role,permissions,active",
      [name, email, hash]
    );
    const user = result.rows[0];
    await logAction(user.id, "student_registered", user.id);
    res.status(201).json({ token: signToken(user), user });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "هذا البريد مسجل بالفعل." });
    console.error(e);
    res.status(500).json({ error: "حدث خطأ أثناء إنشاء الحساب." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
  const user = result.rows[0];
  if (!user || !user.active || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "البريد أو كلمة المرور غير صحيحة." });
  }
  res.json({
    token: signToken(user),
    user: { id: user.id, name: user.name, email: user.email, role: user.role, permissions: user.permissions }
  });
});

app.get("/api/me", auth, (req, res) => res.json({ user: req.user }));

app.get("/api/owner/stats", auth, ownerOnly, async (_req, res) => {
  const [users, subjects, lessons, exams] = await Promise.all([
    pool.query("SELECT role, COUNT(*)::int AS count FROM users GROUP BY role"),
    pool.query("SELECT COUNT(*)::int AS count FROM subjects"),
    pool.query("SELECT COUNT(*)::int AS count FROM lessons"),
    pool.query("SELECT COUNT(*)::int AS count FROM exams")
  ]);
  res.json({
    users: users.rows,
    subjects: subjects.rows[0].count,
    lessons: lessons.rows[0].count,
    exams: exams.rows[0].count
  });
});

app.get("/api/owner/users", auth, ownerOnly, async (_req, res) => {
  const result = await pool.query(
    "SELECT id,name,email,role,permissions,active,created_at FROM users ORDER BY created_at DESC LIMIT 500"
  );
  res.json({ users: result.rows });
});

app.post("/api/owner/moderators", auth, ownerOnly, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const allowed = ["manage_students", "manage_content", "manage_exams", "view_results", "send_notifications"];
  const incoming = req.body.permissions || {};
  const permissions = {};
  for (const key of allowed) permissions[key] = incoming[key] === true;

  if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12) {
    return res.status(400).json({ error: "الاسم والبريد مطلوبان، وكلمة المرور يجب أن تكون 12 حرفًا على الأقل." });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO users(name,email,password_hash,role,permissions) VALUES($1,$2,$3,'moderator',$4) RETURNING id,name,email,role,permissions,active",
      [name, email, hash, JSON.stringify(permissions)]
    );
    await logAction(req.user.id, "moderator_created", result.rows[0].id, { permissions });
    res.status(201).json({ user: result.rows[0] });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "هذا البريد مستخدم بالفعل." });
    console.error(e);
    res.status(500).json({ error: "تعذر إنشاء المشرف." });
  }
});

app.patch("/api/owner/users/:id/status", auth, ownerOnly, async (req, res) => {
  const active = req.body.active === true;
  const id = Number(req.params.id);
  const result = await pool.query(
    "UPDATE users SET active=$1 WHERE id=$2 AND role <> 'owner' RETURNING id,name,email,role,active",
    [active, id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "الحساب غير موجود أو لا يمكن تعديله." });
  await logAction(req.user.id, active ? "user_activated" : "user_deactivated", id);
  res.json({ user: result.rows[0] });
});

app.get("/api/audit", auth, ownerOnly, async (_req, res) => {
  const result = await pool.query(
    `SELECT a.id,a.action,a.target_id,a.details,a.created_at,u.name AS actor_name
     FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id
     ORDER BY a.created_at DESC LIMIT 100`
  );
  res.json({ logs: result.rows });
});

app.get("/api/subjects", auth, async (_req, res) => {
  const result = await pool.query("SELECT * FROM subjects ORDER BY id DESC");
  res.json({ subjects: result.rows });
});

app.post("/api/subjects", auth, can("manage_content"), async (req, res) => {
  const title = String(req.body.title || "").trim();
  const description = String(req.body.description || "").trim();
  if (!title) return res.status(400).json({ error: "اكتب اسم المادة." });
  const result = await pool.query(
    "INSERT INTO subjects(title,description,created_by) VALUES($1,$2,$3) RETURNING *",
    [title, description, req.user.id]
  );
  await logAction(req.user.id, "subject_created", result.rows[0].id);
  res.status(201).json({ subject: result.rows[0] });
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

initDb().then(() => {
  app.listen(PORT, () => console.log(`Rihlat Albakaloria running on ${PORT}`));
}).catch(err => {
  console.error("Startup failed:", err);
  process.exit(1);
});
