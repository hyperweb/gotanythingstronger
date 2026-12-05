// Got Anything Stronger? API: documents, access rules, email-link sign-in.
// Runs on DigitalOcean App Platform with a managed Postgres database.
// Without DATABASE_URL it falls back to an in-memory store (local testing only).
import express from "express";
import crypto from "node:crypto";
import pg from "pg";
import nodemailer from "nodemailer";

const PORT = process.env.PORT || 8080;
const SITE_URL = (process.env.SITE_URL || "http://localhost:" + PORT).replace(/\/$/, "");
const HOSTS = (process.env.HOST_EMAILS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
const SESSION_DAYS = 60;

// ---------- Store ----------
let store;
if (process.env.DATABASE_URL) {
  const pool = new pg.Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_CA ? { ca: process.env.DATABASE_CA } : (process.env.DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false })
  });
  await pool.query(`
    create table if not exists docs (col text not null, id text not null, data jsonb not null, updated_at timestamptz not null default now(), primary key (col, id));
    create table if not exists login_tokens (hash text primary key, email text not null, expires_at timestamptz not null);
    create table if not exists sessions (hash text primary key, email text not null, expires_at timestamptz not null);`);
  store = {
    list: async col => (await pool.query("select id, data from docs where col=$1", [col])).rows,
    get: async (col, id) => (await pool.query("select data from docs where col=$1 and id=$2", [col, id])).rows[0]?.data ?? null,
    set: (col, id, data) => pool.query("insert into docs (col,id,data) values ($1,$2,$3) on conflict (col,id) do update set data=excluded.data, updated_at=now()", [col, id, data]),
    del: (col, id) => pool.query("delete from docs where col=$1 and id=$2", [col, id]),
    putToken: (t, email, mins) => pool.query("insert into login_tokens (hash,email,expires_at) values ($1,$2, now() + ($3 || ' minutes')::interval)", [t, email, String(mins)]),
    takeToken: async t => (await pool.query("delete from login_tokens where hash=$1 and expires_at > now() returning email", [t])).rows[0]?.email ?? null,
    putSession: (s, email) => pool.query("insert into sessions (hash,email,expires_at) values ($1,$2, now() + interval '" + SESSION_DAYS + " days')", [s, email]),
    getSession: async s => (await pool.query("select email from sessions where hash=$1 and expires_at > now()", [s])).rows[0]?.email ?? null,
    delSession: s => pool.query("delete from sessions where hash=$1", [s])
  };
} else {
  console.warn("No DATABASE_URL: using in-memory store. Data will not survive a restart.");
  const docs = new Map(), tokens = new Map(), sess = new Map();
  const k = (c, i) => c + "/" + i;
  store = {
    list: async col => [...docs].filter(([key]) => key.startsWith(col + "/")).map(([key, data]) => ({ id: key.slice(col.length + 1), data })),
    get: async (c, i) => docs.get(k(c, i)) ?? null,
    set: async (c, i, d) => { docs.set(k(c, i), d); },
    del: async (c, i) => { docs.delete(k(c, i)); },
    putToken: async (t, e, m) => { tokens.set(t, { e, x: Date.now() + m * 60000 }); },
    takeToken: async t => { const v = tokens.get(t); tokens.delete(t); return v && v.x > Date.now() ? v.e : null; },
    putSession: async (s, e) => { sess.set(s, e); },
    getSession: async s => sess.get(s) ?? null,
    delSession: async s => { sess.delete(s); }
  };
}

// ---------- Helpers ----------
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const uidFor = email => "u_" + sha("gas:" + email).slice(0, 22);
const validEmail = e => typeof e === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 120;
const ID = /^[A-Za-z0-9_@.+\-:~]{1,200}$/;
const COLS = new Set(["sessions","topics","votes","members","rsvps","bookings","notes","requests","replies","nominations","nomStatus","seatRequests","seatStatus","allowed"]);

function cookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach(p => { const i = p.indexOf("="); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return out;
}
async function who(req) {
  const s = cookies(req).gas_s;
  const email = s ? await store.getSession(sha(s)) : null;
  if (!email) return { uid: null, email: null, host: false, member: false };
  const host = HOSTS.includes(email);
  const member = host || !!(await store.get("allowed", email));
  return { uid: uidFor(email), email, host, member };
}

// ---------- Access rules (mirror of the members' app design) ----------
const PUBLIC_READ = new Set(["sessions", "topics", "votes"]);
const MEMBER_READ = new Set(["members", "rsvps", "bookings", "notes", "requests", "replies"]);
function canRead(u, col, id) {
  if (PUBLIC_READ.has(col)) return true;
  if (MEMBER_READ.has(col)) return u.member;
  if (col === "nominations") return u.host || (u.member && id === u.uid);
  if (col === "allowed") return u.host || (u.email && id === u.email);
  return u.host; // nomStatus, seatRequests, seatStatus
}
function canWrite(u, col, id, next, prev, op) {
  const own = u.member && id === u.uid;
  switch (col) {
    case "sessions": case "notes": case "nomStatus": case "seatStatus": case "allowed": return u.host;
    case "topics":
      if (op === "create") return u.member && typeof next?.title === "string" && next.title.length <= 140;
      return u.host;
    case "votes": return own && (op === "delete" || (Array.isArray(next?.topics) && next.topics.length <= 50));
    case "members": return op === "delete" ? u.host : own;
    case "rsvps": case "bookings": case "nominations": return own;
    case "requests": case "replies":
      if (op === "create") return u.member && next?.byId === u.uid;
      return u.host || (u.member && prev?.byId === u.uid);
    case "seatRequests":
      if (op !== "create") return u.host;
      return !!next && Object.keys(next).every(k => ["name","agency","role","size","discipline","linkedin","email","createdAt"].includes(k))
        && typeof next.name === "string" && next.name.length <= 80 && validEmail(next.email);
    default: return false;
  }
}

// ---------- Email ----------
const mailer = process.env.SMTP_URL ? nodemailer.createTransport(process.env.SMTP_URL) : null;
async function sendLoginLink(email, link) {
  if (process.env.GHL_LOGIN_WEBHOOK) {
    await fetch(process.env.GHL_LOGIN_WEBHOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, login_link: link, source: "gotanythingstronger.ca" }) });
  } else if (mailer) {
    await mailer.sendMail({
      from: process.env.MAIL_FROM || "Got Anything Stronger? <hello@gotanythingstronger.ca>", to: email,
      subject: "Your sign-in link for Got Anything Stronger?",
      text: `Here's your sign-in link for the members' area. It works once and expires in 20 minutes.\n\n${link}\n\nIf you didn't ask for this, ignore this email.`,
      html: `<p>Here's your sign-in link for the members' area. It works once and expires in 20 minutes.</p><p><a href="${link}" style="display:inline-block;background:#E39B37;color:#1A0F06;padding:12px 18px;border-radius:999px;text-decoration:none;font-weight:600">Sign in</a></p><p style="color:#777">If you didn't ask for this, ignore this email.</p>`
    });
  } else {
    console.log("[dev] login link for", email, link);
  }
}
async function notifySeat(rec) {
  if (!process.env.GHL_SEAT_WEBHOOK) return;
  try { await fetch(process.env.GHL_SEAT_WEBHOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...rec, source: "gotanythingstronger.ca" }) }); }
  catch (e) { console.warn("Seat webhook failed", e.message); }
}

// Simple per-IP rate limit for public endpoints
const hits = new Map();
function limited(req, key, max, windowMs) {
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  const k = key + ":" + ip, now = Date.now();
  const arr = (hits.get(k) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(k, arr);
  return arr.length > max;
}

// ---------- Routes ----------
const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "64kb" }));
const api = express.Router();

api.get("/health", (req, res) => res.json({ ok: true }));
api.get("/me", async (req, res) => { const u = await who(req); res.json(u); });

api.post("/auth/link", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!validEmail(email)) return res.status(400).json({ error: "invalid_email" });
  if (limited(req, "link", 5, 15 * 60000)) return res.status(429).json({ error: "rate_limited" });
  const allowed = HOSTS.includes(email) || !!(await store.get("allowed", email));
  if (allowed) {
    const t = crypto.randomBytes(32).toString("base64url");
    await store.putToken(sha(t), email, 20);
    try { await sendLoginLink(email, `${SITE_URL}/api/auth/verify?t=${t}`); } catch (e) { console.warn("Mail failed", e.message); return res.status(502).json({ error: "mail_failed" }); }
  }
  res.json({ ok: true }); // same answer either way, so the member list can't be probed
});
api.get("/auth/verify", async (req, res) => {
  const email = await store.takeToken(sha(String(req.query.t || "")));
  if (!email) return res.redirect(302, SITE_URL + "/?signin=expired#tonight");
  const s = crypto.randomBytes(32).toString("base64url");
  await store.putSession(sha(s), email);
  res.setHeader("Set-Cookie", `gas_s=${s}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${SITE_URL.startsWith("https") ? "; Secure" : ""}`);
  res.redirect(302, SITE_URL + "/#tonight");
});
api.post("/auth/logout", async (req, res) => {
  const s = cookies(req).gas_s; if (s) await store.delSession(sha(s));
  res.setHeader("Set-Cookie", "gas_s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
  res.json({ ok: true });
});

// Read several collections at once: /api/batch?cols=topics,votes
api.get("/batch", async (req, res) => {
  const u = await who(req);
  const cols = String(req.query.cols || "").split(",").filter(c => COLS.has(c));
  const out = {};
  for (const c of cols) {
    const rows = await store.list(c);
    out[c] = rows.filter(r => canRead(u, c, r.id)).map(r => ({ id: r.id, data: r.data }));
  }
  res.json(out);
});
function parsePath(p) {
  const [col, id, ...rest] = String(p || "").split("/");
  if (!COLS.has(col) || rest.length || (id !== undefined && !ID.test(id))) return null;
  return { col, id };
}
api.get("/doc", async (req, res) => {
  const p = parsePath(req.query.path); if (!p || !p.id) return res.status(400).json({ error: "bad_path" });
  const u = await who(req); if (!canRead(u, p.col, p.id)) return res.status(403).json({ error: "not_granted" });
  const data = await store.get(p.col, p.id); res.json({ id: p.id, exists: data != null, data });
});
api.post("/doc", async (req, res) => { // body: {path, op: set|update|delete|add, data}
  const { op, data } = req.body || {};
  const p = parsePath(req.body?.path); if (!p) return res.status(400).json({ error: "bad_path" });
  const u = await who(req);
  if (op === "add") {
    if (p.col === "seatRequests" && limited(req, "seat", 5, 60 * 60000)) return res.status(429).json({ error: "rate_limited" });
    const id = crypto.randomBytes(10).toString("hex");
    if (!canWrite(u, p.col, id, data, null, "create")) return res.status(403).json({ error: "not_granted" });
    await store.set(p.col, id, data);
    if (p.col === "seatRequests") notifySeat(data);
    return res.json({ id });
  }
  if (!p.id) return res.status(400).json({ error: "bad_path" });
  const prev = await store.get(p.col, p.id);
  if (op === "delete") {
    if (!canWrite(u, p.col, p.id, null, prev, "delete")) return res.status(403).json({ error: "not_granted" });
    await store.del(p.col, p.id); return res.json({ ok: true });
  }
  if (op !== "set" && op !== "update") return res.status(400).json({ error: "bad_op" });
  if (op === "update" && prev == null) return res.status(404).json({ error: "not_found" });
  const next = op === "update" ? { ...prev, ...data } : data;
  if (typeof next !== "object" || next === null || Array.isArray(next)) return res.status(400).json({ error: "bad_body" });
  if (!canWrite(u, p.col, p.id, next, prev, prev == null ? "create" : "update")) return res.status(403).json({ error: "not_granted" });
  await store.set(p.col, p.id, next); res.json({ ok: true });
});

app.use("/api", api);
// Local testing convenience: serve the site too. On App Platform the static site component serves it.
if (process.env.SERVE_STATIC) app.use(express.static(process.env.SERVE_STATIC));
app.listen(PORT, () => console.log("API listening on", PORT));
