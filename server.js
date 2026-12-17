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
  throw new Error("Missing JWT_SECRET or DATABASE_URL");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use("/api/auth", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30
}));

// ملفات الموقع
app.get("/", (_req, res) =>
  res.sendFile(path.join(__dirname, "index.html"))
);

app.get("/style.css", (_req, res) =>
  res.sendFile(path.join(__dirname, "style.css"))
);

app.get("/app.js", (_req, res) =>
  res.sendFile(path.join(__dirname, "app.js"))
);

// تجهيز قاعدة البيانات
async function initDb() {
  const fs = require("fs");
  const schema = fs.readFileSync(
    path.join(__dirname, "schema.sql"),
    "utf8"
  );

  await pool.query(schema);

  const email = String(process.env.OWNER_EMAIL || "")
    .trim()
    .toLowerCase();

  const password = String(process.env.OWNER_PASSWORD || "");

  if (!email || !password) {
    console.warn("Owner account not seeded.");
    return;
  }

  if (password.length < 12) {
    throw new Error("OWNER_PASSWORD must be at least 12 characters.");
  }

  const existing = await pool.query(
    "SELECT id FROM users WHERE email=$1",
    [email]
  );

  if (existing.rowCount === 0) {
    const hash = await bcrypt.hash(password, 12);

    await pool.query(
      `INSERT INTO users(name,email,password_hash,role)
       VALUES($1,$2,$3,'owner')`,
      ["مالك المنصة", email, hash]
    );
  }
}

// تشغيل تجهيز قاعدة البيانات مرة واحدة
let dbInitPromise;

function ensureDb() {
  if (!dbInitPromise) {
    dbInitPromise = initDb().catch(err => {
      dbInitPromise = null;
      throw err;
    });
  }

  return dbInitPromise;
}

// التأكد من قاعدة البيانات قبل تنفيذ API
app.use("/api", async (_req, res, next) => {
  try {
    await ensureDb();
    next();
  } catch (err) {
    console.error("Database initialization failed:", err);
    res.status(500).json({
      error: "تعذر تجهيز قاعدة البيانات."
    });
  }
});

function signToken(user) {
  return jwt.sign(
    { id: user.id },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

async function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({
        error: "سجّل الدخول أولاً."
      });
    }

    const payload = jwt.verify(token, JWT_SECRET);

    const result = await pool.query(
      `SELECT id,name,email,role,permissions,active
       FROM users WHERE id=$1`,
      [payload.id]
    );

    if (!result.rowCount || !result.rows[0].active) {
      return res.status(401).json({
        error: "الحساب غير متاح."
      });
    }

    req.user = result.rows[0];
    next();

  } catch {
    return res.status(401).json({
      error: "انتهت الجلسة أو رمز الدخول غير صالح."
    });
  }
}

function ownerOnly(req, res, next) {
  if (req.user.role !== "owner") {
    return res.status(403).json({
      error: "هذه الصلاحية للمالك فقط."
    });
  }

  next();
}

function can(permission) {
  return (req, res, next) => {
    if (["owner", "admin"].includes(req.user.role)) {
      return next();
    }

    if (
      req.user.role === "moderator" &&
      req.user.permissions?.[permission] === true
    ) {
      return next();
    }

    return res.status(403).json({
      error: "ليس لديك الصلاحية المطلوبة."
    });
  };
}

async function logAction(
  actorId,
  action,
  targetId = null,
  details = {}
) {
  await pool.query(
    `INSERT INTO audit_logs
     (actor_id,action,target_id,details)
     VALUES($1,$2,$3,$4)`,
    [actorId, action, targetId, JSON.stringify(details)]
  );
}

// فحص الاتصال
app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      ok: true,
      app: "رحلة البكالوريا"
    });
  } catch {
    res.status(503).json({ ok: false });
  }
});

// إنشاء حساب طالب
app.post("/api/auth/register", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();
    const password = String(req.body.password || "");

    if (
      name.length < 2 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      password.length < 10
    ) {
      return res.status(400).json({
        error: "أدخل اسمًا صحيحًا وبريدًا صالحًا وكلمة مرور 10 أحرف على الأقل."
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (name,email,password_hash,role)
       VALUES($1,$2,$3,'student')
       RETURNING id,name,email,role,permissions,active`,
      [name, email, hash]
    );

    const user = result.rows[0];

    await logAction(user.id, "student_registered", user.id);

    res.status(201).json({
      token: signToken(user),
      user
    });

  } catch (e) {
    if (e.code === "23505") {
      return res.status(409).json({
        error: "هذا البريد مسجل بالفعل."
      });
    }

    console.error(e);

    res.status(500).json({
      error: "حدث خطأ أثناء إنشاء الحساب."
    });
  }
});

// تسجيل الدخول
app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    const user = result.rows[0];

    if (
      !user ||
      !user.active ||
      !(await bcrypt.compare(password, user.password_hash))
    ) {
      return res.status(401).json({
        error: "البريد أو كلمة المرور غير صحيحة."
      });
    }

    res.json({
      token: signToken(user),
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        permissions: user.permissions
      }
    });

  } catch (e) {
    console.error(e);
    res.status(500).json({
      error: "حدث خطأ أثناء تسجيل الدخول."
    });
  }
});

// بيانات المستخدم
app.get("/api/me", auth, (req, res) => {
  res.json({ user: req.user });
});

// إحصائيات المالك
app.get("/api/owner/stats", auth, ownerOnly, async (_req, res) => {
  const [users, subjects, lessons, exams] = await Promise.all([
    pool.query(
      "SELECT role, COUNT(*)::int AS count FROM users GROUP BY role"
    ),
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

// قائمة المستخدمين
app.get("/api/owner/users", auth, ownerOnly, async (_req, res) => {
  const result = await pool.query(
    `SELECT id,name,email,role,permissions,active,created_at
     FROM users ORDER BY created_at DESC LIMIT 500`
  );

  res.json({ users: result.rows });
});

// إنشاء مشرف
app.post("/api/owner/moderators", auth, ownerOnly, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "")
    .trim()
    .toLowerCase();
  const password = String(req.body.password || "");

  const allowed = [
    "manage_students",
    "manage_content",
    "manage_exams",
    "view_results",
    "send_notifications"
  ];

  const incoming = req.body.permissions || {};
  const permissions = {};

  for (const key of allowed) {
    permissions[key] = incoming[key] === true;
  }

  if (
    name.length < 2 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    password.length < 12
  ) {
    return res.status(400).json({
      error: "الاسم والبريد مطلوبان، وكلمة المرور يجب أن تكون 12 حرفًا على الأقل."
    });
  }

  try {
    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (name,email,password_hash,role,permissions)
       VALUES($1,$2,$3,'moderator',$4)
       RETURNING id,name,email,role,permissions,active`,
      [name, email, hash, JSON.stringify(permissions)]
    );

    await logAction(
      req.user.id,
      "moderator_created",
      result.rows[0].id,
      { permissions }
    );

    res.status(201).json({
      user: result.rows[0]
    });

  } catch (e) {
    if (e.code === "23505") {
      return res.status(409).json({
        error: "هذا البريد مستخدم بالفعل."
      });
    }

    console.error(e);

    res.status(500).json({
      error: "تعذر إنشاء المشرف."
    });
  }
});

// تفعيل وإيقاف الحسابات
app.patch(
  "/api/owner/users/:id/status",
  auth,
  ownerOnly,
  async (req, res) => {
    const active = req.body.active === true;
    const id = Number(req.params.id);

    const result = await pool.query(
      `UPDATE users SET active=$1
       WHERE id=$2 AND role <> 'owner'
       RETURNING id,name,email,role,active`,
      [active, id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "الحساب غير موجود أو لا يمكن تعديله."
      });
    }

    await logAction(
      req.user.id,
      active ? "user_activated" : "user_deactivated",
      id
    );

    res.json({ user: result.rows[0] });
  }
);

// سجل النشاطات
app.get("/api/audit", auth, ownerOnly, async (_req, res) => {
  const result = await pool.query(
    `SELECT a.id,a.action,a.target_id,a.details,
     a.created_at,u.name AS actor_name
     FROM audit_logs a
     LEFT JOIN users u ON u.id=a.actor_id
     ORDER BY a.created_at DESC LIMIT 100`
  );

  res.json({ logs: result.rows });
});

// المواد الدراسية
app.get("/api/subjects", auth, async (_req, res) => {
  const result = await pool.query(
    "SELECT * FROM subjects ORDER BY id DESC"
  );

  res.json({ subjects: result.rows });
});

app.post(
  "/api/subjects",
  auth,
  can("manage_content"),
  async (req, res) => {
    const title = String(req.body.title || "").trim();
    const description = String(req.body.description || "").trim();

    if (!title) {
      return res.status(400).json({
        error: "اكتب اسم المادة."
      });
    }

    const result = await pool.query(
      `INSERT INTO subjects(title,description,created_by)
       VALUES($1,$2,$3) RETURNING *`,
      [title, description, req.user.id]
    );

    await logAction(
      req.user.id,
      "subject_created",
      result.rows[0].id
    );

    res.status(201).json({
      subject: result.rows[0]
    });
  }
);

// الصفحة الرئيسية لأي مسار غير معروف
app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// تصدير التطبيق إلى Vercel
module.exports = app;

// التشغيل المحلي فقط
if (require.main === module) {
  ensureDb()
    .then(() => {
      app.listen(PORT, () => {
        console.log(`Rihlat Albakaloria running on ${PORT}`);
      });
    })
    .catch(err => {
      console.error("Startup failed:", err);
      process.exit(1);
    });
}
