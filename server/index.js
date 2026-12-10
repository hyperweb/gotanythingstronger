// Got Anything Stronger? API: documents, access rules, email-link sign-in.
// Runs on a DigitalOcean droplet (or App Platform) with Postgres.
// Without DATABASE_URL it falls back to an in-memory store (local testing only).
import express from "express";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile, readdir, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import pg from "pg";
import nodemailer from "nodemailer";

const PORT = process.env.PORT || 8080;
const SITE_URL = (process.env.SITE_URL || "http://localhost:" + PORT).replace(/\/$/, "");
const HOSTS = (process.env.HOST_EMAILS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
const SESSION_DAYS = 60;
const SENDER_ADDRESS = process.env.SENDER_ADDRESS || "Hyperweb Communications Inc., 2192 Emily Circle, Oakville, Ontario, Canada";
const INVITE_DAYS = 7;
const HOST_NAME = process.env.HOST_NAME || "Carl";
const ALERT_EMAILS = (process.env.ALERT_EMAILS || process.env.HOST_EMAILS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);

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
const COLS = new Set(["sessions","topics","votes","members","rsvps","bookings","notes","requests","replies","nominations","nomStatus","seatRequests","seatStatus","allowed","asks","outreach","optout","attendance","runNotes","people","topicPrep","reminders"]);

function cookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach(p => { const i = p.indexOf("="); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return out;
}
async function who(req) {
  const c = cookies(req), s = c.gas_s;
  const vid = /^[A-Za-z0-9_-]{20,64}$/.test(c.gas_v || "") ? "v_" + sha("voter:" + c.gas_v).slice(0, 22) : null; // anonymous voter id
  const email = s ? await store.getSession(sha(s)) : null;
  if (!email) return { uid: null, email: null, host: false, owner: false, member: false, vid };
  // Owners (HOST_EMAILS on the server) always host and are the only ones who can hand out the host role.
  // Hosts are members whose member record has host: true, set from Back bar → Members.
  const owner = HOSTS.includes(email);
  const al = owner ? null : await store.get("allowed", email);
  const host = owner || !!al?.host;
  const member = host || !!al;
  return { uid: uidFor(email), email, host, owner, member, vid };
}

// ---------- Access rules (mirror of the members' app design) ----------
const PUBLIC_READ = new Set(["sessions", "topics", "votes"]);
const MEMBER_READ = new Set(["members", "rsvps", "bookings", "notes", "requests", "replies", "asks"]);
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
    case "allowed": // only an owner can give or take away the host role, or remove a host
      if (!u.host) return false;
      if (op === "delete") return !prev?.host || u.owner;
      return !!next?.host === !!prev?.host || u.owner;
    case "sessions": case "notes": case "nomStatus": case "seatStatus": case "asks": case "attendance": case "runNotes": case "topicPrep": return u.host;
    case "topics":
      if (op === "create") return u.member && typeof next?.title === "string" && next.title.length <= 140;
      return u.host;
    case "votes": { // anyone can vote: members under their member id, visitors under their anonymous voter id
      const mine = own || (!!u.vid && id === u.vid);
      return mine && (op === "delete" || (Array.isArray(next?.topics) && next.topics.length <= 50 && next.topics.every(t => typeof t === "string" && t.length <= 60)));
    }
    case "members": return op === "delete" ? u.host : own;
    case "bookings": return own || u.host; // hosts can take a booking off a call
    case "rsvps": case "nominations": return own;
    case "requests": case "replies":
      if (op === "create") return u.member && next?.byId === u.uid;
      return u.host || (u.member && prev?.byId === u.uid);
    case "seatRequests":
      if (op !== "create") return u.host;
      return !!next && Object.keys(next).every(k => ["name","agency","role","size","discipline","linkedin","email","createdAt","via"].includes(k))
        && typeof next.name === "string" && next.name.length <= 80 && validEmail(next.email);
    default: return false;
  }
}

// ---------- Email ----------
// Sends directly over SMTP (e.g. Resend). Without SMTP_URL, emails are written to the log.
// Go High Level is optional: if its webhooks are set, events are copied there too.
const mailer = process.env.SMTP_URL ? nodemailer.createTransport(process.env.SMTP_URL) : null;
const MAIL_FROM = process.env.MAIL_FROM || "Got Anything Stronger? <hello@gotanythingstronger.ca>";
const REPLY_TO = process.env.REPLY_TO || HOSTS[0] || undefined;
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function renderEmail({ heading, paras = [], button, after = [], small, footer }) {
  const p = t => `<p style="margin:0 0 14px;font-size:16px;line-height:1.55;color:#2a211a">${t}</p>`;
  const btn = button ? `<p style="margin:22px 0"><a href="${esc(button.url)}" style="display:inline-block;background:#E39B37;color:#1A0F06;padding:13px 22px;border-radius:999px;text-decoration:none;font-weight:700;font-size:16px">${esc(button.label)}</a></p>` : "";
  const html = `<!doctype html><html><body style="margin:0;background:#f4ede4;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4ede4;padding:28px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border-radius:14px;overflow:hidden">
<tr><td style="background:#1A0F06;padding:18px 26px;color:#F3E9DC;font-weight:800;letter-spacing:.06em;font-size:14px">GOT ANYTHING STRONGER<span style="color:#E39B37">?</span></td></tr>
<tr><td style="padding:28px 26px 10px">
${heading ? `<h1 style="margin:0 0 16px;font-size:24px;line-height:1.25;color:#1A0F06">${esc(heading)}</h1>` : ""}
${paras.map(p).join("")}${btn}${after.map(p).join("")}
</td></tr>
<tr><td style="padding:6px 26px 24px;font-size:13px;color:#8a7d70;line-height:1.5">${small ? esc(small) + "<br><br>" : ""}Your clients get the polished version. This room gets the real one.<br><a href="${SITE_URL}" style="color:#8a7d70">${SITE_URL.replace(/^https?:\/\//, "")}</a>${footer ? "<br><br>" + footer : ""}</td></tr>
</table></td></tr></table></body></html>`;
  const strip = t => String(t).replace(/<a href="([^"]+)"[^>]*>([^<]+)<\/a>/g, (m, u, l) => u === l ? u : `${l} (${u})`).replace(/<br\s*\/?>/g, "\n").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'");
  const text = [heading, ...paras.map(strip), button ? `${button.label}: ${button.url}` : "", ...after.map(strip), small || "", SITE_URL, footer ? strip(footer.replace(/<a href="([^"]+)"[^>]*>([^<]+)<\/a>/g, "$2: $1")) : ""].filter(Boolean).join("\n\n");
  return { html, text };
}
async function sendMail(to, subject, body, opts = {}) {
  const list = (Array.isArray(to) ? to : [to]).filter(Boolean);
  if (!list.length) return false;
  const { html, text } = renderEmail(body);
  if (!mailer) { console.log(`[mail not configured] to=${list.join(",")} subject="${subject}"\n${text}\n`); return false; }
  for (const addr of list) {
    try { await mailer.sendMail({ from: MAIL_FROM, replyTo: opts.replyTo ?? REPLY_TO, to: addr, subject, html, text, headers: opts.headers }); }
    catch (e) { console.warn("Mail failed to", addr, e.message); if (opts.throwOnFail) throw e; }
  }
  return true;
}
async function ghl(url, payload) {
  if (!url) return;
  try { await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...payload, source: "gotanythingstronger.ca" }) }); }
  catch (e) { console.warn("GHL webhook failed", e.message); }
}

async function sendLoginLink(email, link) {
  if (!mailer && process.env.GHL_LOGIN_WEBHOOK) return ghl(process.env.GHL_LOGIN_WEBHOOK, { email, login_link: link });
  if (!mailer) { console.log("[sign-in link] for", email, link); return; }
  await sendMail(email, "Your sign-in link for Got Anything Stronger?", {
    heading: "Here's your way in.",
    paras: ["Tap the button to sign in to the members' area. It works once and expires in 20 minutes."],
    button: { label: "Sign in", url: link },
    small: "If you didn't ask for this, you can ignore this email."
  }, { throwOnFail: true });
}

// Next scheduled call, for invite emails
async function nextCallLine() {
  const s = (await scheduleAhead(1))[0];
  if (!s) return "";
  const d = new Date(s.date + "T12:00:00");
  const t = hm => { const [h, m] = String(hm || "").split(":").map(Number); if (isNaN(h)) return ""; return (h % 12 || 12) + ":" + String(m || 0).padStart(2, "0"); };
  const ap = hm => (Number(String(hm).split(":")[0]) >= 12 ? "pm" : "am");
  const day = d.toLocaleDateString("en-CA", { weekday: "long", month: "long", day: "numeric" });
  return `The next call is ${day}, ${t(s.start || "16:00")} to ${t(s.end || "17:30")} ${ap(s.end || "17:30")} Eastern.`;
}
async function memberName(uid, fallback) {
  const m = await store.get("members", uid);
  return (m && m.name) || fallback || "A member";
}
async function memberEmails() {
  const set = new Set(HOSTS);
  for (const r of await store.list("allowed")) if (validEmail(r.id)) set.add(r.id);
  return [...set];
}


// ---------- Calendar ----------
// Calls are the second Thursday of every month, 4:00 to 5:30 pm Eastern. Saved calls (Back bar) override times and theme.
const FIRST_CALL = process.env.FIRST_CALL || "2026-12-10";
function secondThursdays(fromISO, count) {
  const out = []; let [y, m] = fromISO.split("-").map(Number);
  while (out.length < count) {
    const first = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();          // 0 Sun .. 4 Thu
    const day = 1 + ((4 - first + 7) % 7) + 7;
    const iso = `${y}-${String(m).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
    if (iso >= fromISO) out.push(iso);
    m++; if (m > 12) { m = 1; y++; }
  }
  return out;
}
async function scheduleAhead(count = 12) {
  const today = new Date().toLocaleDateString("en-CA", { timeZone: "America/Toronto" });
  const from = today > FIRST_CALL ? today : FIRST_CALL;
  const saved = new Map((await store.list("sessions")).filter(r => r.data?.date).map(r => [r.data.date, r.data]));
  const dates = new Set(secondThursdays(from, count));
  for (const d of saved.keys()) if (d >= from) dates.add(d);
  const calls = [...dates].sort().slice(0, count).map(date => ({ date, start: "16:00", end: "17:30", ...(saved.get(date) || {}) }));
  // Fill unthemed calls with topics in vote order (same rule as the site)
  const counts = {};
  for (const r of await store.list("votes")) for (const t of (r.data?.topics || [])) counts[t] = (counts[t] || 0) + 1;
  const ranked = (await store.list("topics")).map(r => ({ id: r.id, ...r.data, votes: counts[r.id] || 0 }))
    .filter(t => t.status !== "explored" && t.title).sort((a, b) => b.votes - a.votes || String(a.createdAt || "").localeCompare(String(b.createdAt || "")));
  const used = new Set(ranked.filter(t => calls.some(c => c.theme === t.title)).map(t => t.id));
  for (const c of calls) if (!c.theme) { const t = ranked.find(t => !used.has(t.id)); if (t) { used.add(t.id); c.likely = t.title; } }
  return calls;
}
const icsEsc = t => String(t || "").replace(/\\/g, "\\\\").replace(/;/g, "\;").replace(/,/g, "\\,").replace(/\n/g, "\\n");
const fold = line => line.length <= 74 ? line : line.match(/.{1,74}/g).join("\r\n ");
function buildIcs(calls, name) {
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+/, "");
  const L = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Got Anything Stronger//Calls//EN", "CALSCALE:GREGORIAN", "METHOD:PUBLISH",
    "X-WR-CALNAME:" + icsEsc(name), "X-WR-TIMEZONE:America/Toronto", "REFRESH-INTERVAL;VALUE=DURATION:PT12H", "X-PUBLISHED-TTL:PT12H",
    "BEGIN:VTIMEZONE", "TZID:America/Toronto",
    "BEGIN:DAYLIGHT", "TZOFFSETFROM:-0500", "TZOFFSETTO:-0400", "TZNAME:EDT", "DTSTART:19700308T020000", "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU", "END:DAYLIGHT",
    "BEGIN:STANDARD", "TZOFFSETFROM:-0400", "TZOFFSETTO:-0500", "TZNAME:EST", "DTSTART:19701101T020000", "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU", "END:STANDARD",
    "END:VTIMEZONE"];
  for (const c of calls) {
    const d = c.date.replace(/-/g, ""), t = x => String(x).replace(":", "") + "00";
    const desc = `Free monthly call for agency owners. ${c.theme ? "Theme: " + c.theme + ". " : c.likely ? "Leading the vote right now: " + c.likely + ". Members vote, so this can change. " : "Members vote on the theme. "}The video link and agenda are in the members' area: ${SITE_URL}/#tonight`;
    L.push("BEGIN:VEVENT", `UID:gas-${c.date}@gotanythingstronger.ca`, `DTSTAMP:${stamp}`,
      `DTSTART;TZID=America/Toronto:${d}T${t(c.start)}`, `DTEND;TZID=America/Toronto:${d}T${t(c.end)}`,
      "SUMMARY:" + icsEsc("Got Anything Stronger?" + (c.theme ? " · " + c.theme : "")),
      "DESCRIPTION:" + icsEsc(desc), "LOCATION:" + icsEsc("Zoom (link in the members' area)"), "URL:" + SITE_URL + "/#tonight",
      "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:Got Anything Stronger? starts in 30 minutes", "TRIGGER:-PT30M", "END:VALARM",
      "END:VEVENT");
  }
  L.push("END:VCALENDAR");
  return L.map(fold).join("\r\n") + "\r\n";
}

// ---------- Events: what happens after a write ----------
async function onSeatRequest(rec) {
  if (rec.via && ID.test(rec.via)) {
    const o = await store.get("outreach", rec.via);
    if (o) await store.set("outreach", rec.via, { ...o, status: "requested", requestedAt: new Date().toISOString() });
  }
  await sendMail(rec.email, "Got your request", {
    heading: `Thanks, ${String(rec.name || "").split(" ")[0] || "there"}.`,
    paras: [
      "Your request to pull up a stool is in. Every request gets a personal look, because the mix of the room matters.",
      `If it's a fit, you'll hear from ${esc(HOST_NAME)} directly with an invite and the next call date.`
    ]
  });
  await sendMail(ALERT_EMAILS, `New seat request: ${rec.name}, ${rec.agency || ""}`, {
    heading: "New seat request",
    paras: [`<strong>${esc(rec.name)}</strong>, ${esc(rec.agency)}`, esc([rec.role, rec.size, rec.discipline].filter(Boolean).join(" · ")), esc(rec.email), rec.linkedin ? `<a href="${esc(rec.linkedin)}">LinkedIn</a>` : ""].filter(Boolean),
    button: { label: "Review in the Back bar", url: SITE_URL + "/#back-bar" }
  }, { replyTo: rec.email });
  await ghl(process.env.GHL_SEAT_WEBHOOK, rec);
}
async function onReferral(byUid, byEmail, item) {
  const by = await memberName(byUid, byEmail);
  const ask = item.askId ? await store.get("asks", item.askId) : null;
  await sendMail(ALERT_EMAILS, `New referral from ${by}: ${item.name}`, {
    heading: "New referral",
    paras: [
      `<strong>${esc(item.name)}</strong>, ${esc(item.agency)} · ${esc([item.discipline, item.size].filter(Boolean).join(" · "))}`,
      `Referred by ${esc(by)}${ask ? ` for "${esc(ask.title)}"` : ""}.`,
      item.why ? `"${esc(item.why)}"` : "",
      item.friction ? `Friction noted: ${esc(item.friction)}` : ""
    ].filter(Boolean),
    button: { label: "Approve or decline", url: SITE_URL + "/#back-bar" }
  });
  await ghl(process.env.GHL_REFERRAL_WEBHOOK, { ...item, referredBy: by });
}
async function onAsk(ask) {
  if (ask.notify === false) return;
  const to = await memberEmails();
  await sendMail(to, `Who do you know? ${ask.title}`, {
    heading: "Who do you know?",
    paras: [`The room is looking for: <strong>${esc(ask.title)}</strong>`, ask.detail ? esc(ask.detail) : "", "Your network is half of what makes this room work. If someone comes to mind, refer them. The host reviews every referral, then they get an invite that says you sent them."].filter(Boolean),
    button: { label: "Refer someone", url: `${SITE_URL}/?ask=${encodeURIComponent(ask.id)}#save-a-seat` }
  });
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
const jsonSmall = express.json({ limit: "64kb" }), jsonPhoto = express.json({ limit: "1mb" });
app.use((req, res, next) => (req.path === "/api/photo" ? jsonPhoto : jsonSmall)(req, res, next));
const api = express.Router();

api.get("/health", (req, res) => res.json({ ok: true }));
// Subscribe feed (all upcoming calls) or one call: /api/calendar.ics?date=2026-12-10
api.get("/calendar.ics", async (req, res) => {
  const calls = await scheduleAhead(12);
  const date = String(req.query.date || "");
  const pick = /^\d{4}-\d{2}-\d{2}$/.test(date) ? calls.filter(c => c.date === date) : calls;
  res.setHeader("Content-Type", "text/calendar; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=900");
  if (date) res.setHeader("Content-Disposition", `attachment; filename="got-anything-stronger-${date}.ics"`);
  else if (req.query.download) res.setHeader("Content-Disposition", 'attachment; filename="got-anything-stronger.ics"');
  res.send(buildIcs(pick.length ? pick : [{ date, start: "16:00", end: "17:30" }].filter(() => /^\d{4}-\d{2}-\d{2}$/.test(date)), "Got Anything Stronger?"));
});
api.get("/schedule", async (req, res) => res.json((await scheduleAhead(12)).map(({ date, start, end, theme, likely }) => ({ date, start, end, theme: theme || "", likely: likely || "" }))));
api.get("/me", async (req, res) => {
  const u = await who(req);
  if (!u.vid) { // first visit: give the browser an anonymous voter cookie so it can vote without signing in
    const v = crypto.randomBytes(18).toString("base64url");
    res.setHeader("Set-Cookie", `gas_v=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${400 * 86400}${SITE_URL.startsWith("https") ? "; Secure" : ""}`);
    u.vid = "v_" + sha("voter:" + v).slice(0, 22);
  }
  res.json(u);
});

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
  // Same answer whether or not the email is a member, so the member list can't be probed.
  res.json({ ok: true, mail: !!mailer || !!process.env.GHL_LOGIN_WEBHOOK });
});
api.get("/auth/verify", async (req, res) => {
  const email = await store.takeToken(sha(String(req.query.t || "")));
  if (!email) return res.redirect(302, SITE_URL + "/?signin=expired#tonight");
  const s = crypto.randomBytes(32).toString("base64url");
  await store.putSession(sha(s), email);
  const al = await store.get("allowed", email); // track who has accepted (for the Back bar)
  await store.set("people", uidFor(email), { email, name: al?.name || "" }); // lets the host see who an RSVP belongs to
  if (al) { const now = new Date().toISOString(); await store.set("allowed", email, { ...al, signedInAt: al.signedInAt || now, lastSignInAt: now }); }
  res.setHeader("Set-Cookie", `gas_s=${s}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${SITE_URL.startsWith("https") ? "; Secure" : ""}`);
  const to = ["tonight", "regulars", "on-tap"].includes(req.query.to) ? req.query.to : "tonight";
  res.redirect(302, SITE_URL + "/#" + to);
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
    if (p.col === "seatRequests") onSeatRequest(data).catch(e => console.warn(e.message));
    if (p.col === "asks") onAsk({ ...data, id }).catch(e => console.warn(e.message));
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
  if (p.col === "sessions" && prev?.deck && !("deck" in next)) next.deck = prev.deck; // the deck is only changed by /api/deck
  if (!canWrite(u, p.col, p.id, next, prev, prev == null ? "create" : "update")) return res.status(403).json({ error: "not_granted" });
  if (p.col === "votes" && p.id.startsWith("v_")) { // slow down vote stuffing from one connection
    if (limited(req, "vote", 120, 60 * 60000)) return res.status(429).json({ error: "rate_limited" });
    if (prev == null && limited(req, "voter", 10, 24 * 60 * 60000)) return res.status(429).json({ error: "rate_limited" });
  }
  await store.set(p.col, p.id, next); res.json({ ok: true });
  if (p.col === "allowed" && !!next.host !== !!prev?.host) onHostRole(p.id, next, !!next.host, u.email).catch(e => console.warn(e.message));
  if (p.col === "sessions") onCallHosts(next, prev, u.email).catch(e => console.warn(e.message));
  if (p.col === "nominations") {
    const before = new Set((prev?.items || []).map(i => i.id));
    for (const it of (next.items || []).filter(i => i && !before.has(i.id))) onReferral(u.uid, u.email, it).catch(e => console.warn(e.message));
  }
});

// Host sends an invitation: adds the email to the member list and emails a 7-day sign-in link.
// kind: direct | seat (refId = seat request id) | referral (refId = nomination item id)
api.post("/invite", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const email = String(req.body?.email || "").trim().toLowerCase();
  const name = String(req.body?.name || "").trim().slice(0, 80);
  const note = String(req.body?.note || "").trim().slice(0, 1500);
  const kind = ["direct", "seat", "referral"].includes(req.body?.kind) ? req.body.kind : "direct";
  const refId = String(req.body?.refId || "");
  if (!validEmail(email)) return res.status(400).json({ error: "invalid_email" });
  let referrer = null;
  if (kind === "referral") {
    for (const r of await store.list("nominations")) if ((r.data?.items || []).some(i => i.id === refId)) { referrer = await memberName(r.id); break; }
  }
  const now = new Date().toISOString();
  const prevAllowed = await store.get("allowed", email);
  await store.set("allowed", email, { ...(prevAllowed || {}), email, name: name || prevAllowed?.name || "", addedAt: prevAllowed?.addedAt || now, invitedAt: now, via: kind });
  if (kind === "seat" && ID.test(refId)) await store.set("seatStatus", refId, { status: "invited", at: now });
  if (kind === "referral" && ID.test(refId)) await store.set("nomStatus", refId, { status: "approved", at: now });
  const t = crypto.randomBytes(32).toString("base64url");
  await store.putToken(sha(t), email, INVITE_DAYS * 24 * 60);
  const link = `${SITE_URL}/api/auth/verify?t=${t}`;
  const first = name.split(" ")[0];
  const next = await nextCallLine();
  const mailed = await sendMail(email, referrer ? `${referrer} saved you a seat` : `${HOST_NAME} saved you a seat`, {
    heading: `${first ? first + ", pull" : "Pull"} up a stool.`,
    paras: [
      referrer ? `${esc(referrer)} thinks you'd be good for the room, and ${esc(HOST_NAME)} agrees.` : (note ? "" : `${esc(HOST_NAME)} would like you in the room.`),
      ...(note ? note.split(/\n\s*\n/).map(x => esc(x.trim()).replace(/\n/g, "<br>")) : []),
      "Got Anything Stronger? is a free monthly call for agency owners. 90 minutes, no pitches, no poaching, and members pick the topics. Your clients get the polished version. This room gets the real one.",
      next ? esc(next) : ""
    ].filter(Boolean),
    button: { label: "Take your seat", url: link },
    after: ["The button signs you straight in so you can set up your member card, vote on topics and RSVP."],
    small: `The button works once and lasts ${INVITE_DAYS} days. After that, sign in any time at the site with this email.`
  }, { replyTo: HOSTS[0] });
  if (!mailed) console.log("[invite link] for", email, link);
  await ghl(process.env.GHL_INVITE_WEBHOOK, { email, name, kind, referrer, invite_link: link });
  res.json({ ok: true, mailed, link: mailed ? undefined : link }); // host-only: lets the host send the link themselves when email isn't connected
});
api.get("/mail-status", async (req, res) => { const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" }); res.json({ mail: !!mailer }); });

// ---------- Host roles ----------
// The host role (Back bar access) lives on the member record: allowed/<email>.host = true.
// Each call can name a lead host and a host for each segment: sessions/<id>.leadHost and .segHosts.{stool,spot,pour,last} = {uid, name}.
const SEG_NAMES = { stool: "Pull up a stool", spot: "the spotlight", pour: "the main pour", last: "last call" };
// Members who can be picked to host: owners, plus everyone on the member list, with names from their roster card
api.get("/team", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const members = new Map((await store.list("members")).map(r => [r.id, r.data || {}]));
  const out = new Map();
  for (const e of HOSTS) out.set(e, { uid: uidFor(e), email: e, name: members.get(uidFor(e))?.name || (e === HOSTS[0] ? HOST_NAME : ""), host: true, owner: true });
  for (const r of await store.list("allowed")) {
    if (!validEmail(r.id) || out.has(r.id)) continue;
    const uid = uidFor(r.id);
    out.set(r.id, { uid, email: r.id, name: members.get(uid)?.name || r.data?.name || "", host: !!r.data?.host, owner: false, signedIn: !!r.data?.signedInAt });
  }
  res.json([...out.values()].sort((a, b) => (b.owner - a.owner) || (b.host - a.host) || (a.name || a.email).localeCompare(b.name || b.email)));
});
const rosterName = async uid => (await store.get("members", uid))?.name || "";
async function emailForUid(uid) {
  for (const e of HOSTS) if (uidFor(e) === uid) return e;
  for (const r of await store.list("allowed")) if (uidFor(r.id) === uid) return r.id;
  return null;
}
async function onHostRole(email, rec, on, byEmail) {
  if (!on) return; // no email when the role is taken away
  const first = ((await rosterName(uidFor(email))) || rec?.name || "").split(/\s+/)[0];
  const by = (await rosterName(uidFor(byEmail))) || HOST_NAME;
  await sendMail(email, "You've got the keys to the back bar", {
    heading: first ? `${first}, you're a host now.` : "You're a host now.",
    paras: [
      `${esc(by.split(/\s+/)[0])} made you a host of Got Anything Stronger?. You can now open the <strong>Back bar</strong> in the members' area: run the call (timer, attendance, questions and the screen people see), prep topics, set up calls and invite people.`,
      "You can run a single segment or the whole call. Whoever sets up the call picks who hosts what, and you'll get an email when you're on."
    ],
    button: { label: "Open the back bar", url: SITE_URL + "/#back-bar" }
  }, { replyTo: byEmail || HOSTS[0] });
}
// Emails anyone newly assigned to host a call or a segment of it
async function onCallHosts(next, prev, byEmail) {
  if (!next?.date) return;
  const roles = new Map(); // uid -> [what they're hosting]
  const add = (h, what) => { if (h?.uid) roles.set(h.uid, [...(roles.get(h.uid) || []), what]); };
  const was = new Set();
  if (prev?.leadHost?.uid) was.add("lead:" + prev.leadHost.uid);
  for (const [k, h] of Object.entries(prev?.segHosts || {})) if (h?.uid) was.add(k + ":" + h.uid);
  if (next.leadHost?.uid && !was.has("lead:" + next.leadHost.uid)) add(next.leadHost, "the whole call");
  for (const [k, h] of Object.entries(next.segHosts || {})) if (h?.uid && SEG_NAMES[k] && !was.has(k + ":" + h.uid)) add(h, SEG_NAMES[k]);
  if (!roles.size) return;
  const by = (await rosterName(uidFor(byEmail))) || HOST_NAME;
  const when = `${fmtDay(next.date)}, ${fmtClock(next.start || "16:00")} to ${fmtClock(next.end || "17:30")} Eastern`;
  for (const [uid, whats] of roles) {
    const email = await emailForUid(uid); if (!email || email === byEmail) continue;
    const first = ((await rosterName(uid)) || "").split(/\s+/)[0];
    const list = whats.length > 1 ? whats.slice(0, -1).join(", ") + " and " + whats[whats.length - 1] : whats[0];
    const subj = whats.includes("the whole call") ? "You're hosting the call" : "You're hosting " + list;
    await sendMail(email, `${subj} on ${fmtShortDay(next.date)}`, {
      heading: first ? `${first}, you're up.` : "You're up.",
      paras: [
        `${esc(by.split(/\s+/)[0])} has you hosting <strong>${esc(list)}</strong> at Got Anything Stronger? on <strong>${esc(when)}</strong>.`,
        next.theme ? `<strong>Topic:</strong> "${esc(next.theme)}".` : "The topic is whatever the members vote in.",
        "The run of show, the timer and the questions are all in the Back bar under Run the call. Pick the call at the top and your segment shows who's hosting it."
      ],
      button: { label: "Open Run the call", url: SITE_URL + "/#back-bar" }
    }, { replyTo: byEmail || HOSTS[0] });
  }
}

// ---------- Reminders (host) ----------
// For everyone on the member list: are they RSVP'd for the next call, and is their member card filled in?
// The host triggers reminders from the Back bar. Each reminder carries a fresh 7-day sign-in link that lands on the right page.
async function nextCallRef() {
  const s = (await scheduleAhead(1))[0]; if (!s) return null;
  const saved = (await store.list("sessions")).find(r => r.data?.date === s.date);
  return { sid: saved ? saved.id : "call-" + s.date, date: s.date };
}
function cardGaps(m) {
  if (!m) return ["everything"];
  const g = [];
  if (!m.name) g.push("name"); if (!m.agency) g.push("agency");
  if (!m.photoUrl && !m.logoUrl) g.push("photo"); if (!m.linkedin) g.push("LinkedIn");
  if (!m.helpWith) g.push("what you can help with");
  return g;
}
async function reminderRows() {
  const next = await nextCallRef();
  const rows = [];
  for (const r of await store.list("allowed")) {
    const email = r.id; if (!validEmail(email)) continue;
    const a = r.data || {}, uid = uidFor(email);
    const m = await store.get("members", uid), rv = await store.get("rsvps", uid), log = (await store.get("reminders", email)) || {};
    rows.push({ email, name: (m && m.name) || a.name || "", signedIn: !!a.signedInAt, invitedAt: a.invitedAt || a.addedAt || "",
      card: cardGaps(m), rsvp: next ? (rv?.map?.[next.sid] || null) : null, reminded: log });
  }
  return { next, rows };
}
api.get("/reminders", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  res.json({ ...(await reminderRows()), mail: !!mailer });
});
api.post("/remind", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const kind = ["card", "rsvp", "both"].includes(req.body?.kind) ? req.body.kind : null;
  const emails = new Set((Array.isArray(req.body?.emails) ? req.body.emails : []).map(e => String(e).trim().toLowerCase()).filter(validEmail));
  if (!kind || !emails.size || emails.size > 200) return res.status(400).json({ error: "bad_request" });
  if (!mailer) return res.status(409).json({ error: "mail_not_configured" });
  const { next, rows } = await reminderRows();
  const nextLine = await nextCallLine();
  const sent = [], skipped = [];
  for (const row of rows.filter(r => emails.has(r.email))) {
    const needCard = (kind === "card" || kind === "both") && row.card.length > 0;
    const needRsvp = (kind === "rsvp" || kind === "both") && next && !row.rsvp;
    if (!needCard && !needRsvp) { skipped.push({ email: row.email, reason: "nothing missing" }); continue; }
    const t = crypto.randomBytes(32).toString("base64url");
    await store.putToken(sha(t), row.email, INVITE_DAYS * 24 * 60);
    const link = `${SITE_URL}/api/auth/verify?t=${t}&to=${needRsvp ? "tonight" : "regulars"}`;
    const first = (row.name || "").split(/\s+/)[0];
    const gaps = row.card.includes("everything") ? "" : row.card.join(", ").replace(/, ([^,]*)$/, " and $1");
    const cardPara = row.card.includes("everything")
      ? "Your member card is still blank. It's how the room knows who you are and what you're good at, and it takes about two minutes: name, agency, a headshot, your LinkedIn and what you can help with."
      : `Your member card is almost there. It's still missing your ${esc(gaps)}. A full card is how people in the room know who to call when they need your kind of help.`;
    const rsvpPara = `${nextLine ? esc(nextLine) + " " : ""}You haven't RSVP'd yet. One tap to RSVP so we know how many stools to pull up.`;
    const subject = needRsvp && needCard ? "Two quick things before the next call" : needRsvp ? "Are you in for the next call?" : "Finish your member card";
    const lead = (w, W) => first ? `${first}, ${w}` : W;
    const heading = needRsvp && needCard ? lead("two quick things.", "Two quick things.") : needRsvp ? lead("are you in?", "Are you in?") : lead("finish your card.", "Finish your card.");
    const ok = await sendMail(row.email, subject, {
      heading,
      paras: [needRsvp ? rsvpPara : "", needCard ? cardPara + (needRsvp ? " Once you're in, your card is under Regulars." : "") : ""].filter(Boolean),
      button: { label: needRsvp ? (needCard ? "RSVP and finish my card" : "RSVP now") : "Finish my card", url: link },
      small: `The button signs you straight in. It works once and lasts ${INVITE_DAYS} days.`
    }, { replyTo: HOSTS[0] });
    if (!ok) { skipped.push({ email: row.email, reason: "send failed" }); continue; }
    const now = new Date().toISOString(), log = (await store.get("reminders", row.email)) || {};
    await store.set("reminders", row.email, { ...log, ...(needCard ? { card: now, cardCount: (log.cardCount || 0) + 1 } : {}), ...(needRsvp ? { rsvp: now, rsvpSid: next.sid, rsvpCount: (log.rsvpSid === next.sid ? (log.rsvpCount || 0) : 0) + 1 } : {}) });
    sent.push(row.email);
  }
  res.json({ ok: true, sent: sent.length, skipped });
});

// ---------- Bulk outreach (host) ----------
// Emails a personal note asking each person to request a seat. Does NOT add them to the member list.
// Every email has an unsubscribe link; opted-out addresses are never emailed again.
const sleep = ms => new Promise(r => setTimeout(r, ms));
function fillTemplate(t, p) {
  const first = (p.name || "").split(/\s+/)[0] || "there";
  return String(t || "").replace(/\{first_name\}/g, first).replace(/\{name\}/g, p.name || first)
    .replace(/\{note\}/g, p.note || "").replace(/\n{3,}/g, "\n\n");
}
api.post("/outreach", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  if (!mailer) return res.status(409).json({ error: "mail_not_configured" });
  const subject = String(req.body?.subject || "").trim().slice(0, 140);
  const body = String(req.body?.body || "").trim().slice(0, 4000);
  const resend = !!req.body?.resend;
  const list = Array.isArray(req.body?.list) ? req.body.list.slice(0, 50) : [];
  if (!subject || !body || !list.length) return res.status(400).json({ error: "missing_fields" });
  const already = new Map((await store.list("outreach")).map(r => [r.data?.email, r.id]));
  const sent = [], skipped = [];
  const seen = new Set();
  for (const row of list) {
    const email = String(row?.email || "").trim().toLowerCase();
    const name = String(row?.name || "").trim().slice(0, 80);
    const note = String(row?.note || "").trim().slice(0, 400);
    if (!validEmail(email)) { skipped.push({ email: email || "(blank)", reason: "not a valid email" }); continue; }
    if (seen.has(email)) { skipped.push({ email, reason: "listed twice" }); continue; }
    seen.add(email);
    if (await store.get("optout", email)) { skipped.push({ email, reason: "unsubscribed" }); continue; }
    if (HOSTS.includes(email) || await store.get("allowed", email)) { skipped.push({ email, reason: "already a member" }); continue; }
    if (already.has(email) && !resend) { skipped.push({ email, reason: "already contacted" }); continue; }
    const id = already.get(email) || crypto.randomBytes(10).toString("hex");
    const p = { name, note };
    const paras = fillTemplate(body, p).split(/\n\s*\n/).map(x => esc(x.trim()).replace(/\n/g, "<br>")).filter(Boolean);
    const unsub = `${SITE_URL}/api/unsubscribe?o=${id}`;
    try {
      await mailer.sendMail({
        from: MAIL_FROM, replyTo: HOSTS[0], to: email, subject: fillTemplate(subject, p),
        headers: { "List-Unsubscribe": `<${unsub}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" },
        ...renderEmail({
          paras,
          button: { label: "Request my seat", url: `${SITE_URL}/?o=${id}#seat` },
          footer: `Sent by ${esc(HOST_NAME)} for Got Anything Stronger?, ${esc(SENDER_ADDRESS)}. Not for you? <a href="${unsub}" style="color:#8a7d70">Unsubscribe</a> and you won't hear from us again.`
        })
      });
      await store.set("outreach", id, { name, email, note, status: "sent", sentAt: new Date().toISOString() });
      sent.push(email);
    } catch (e) { skipped.push({ email, reason: "send failed: " + e.message.slice(0, 80) }); }
    await sleep(600); // stay under the email provider's rate limit
  }
  res.json({ sent: sent.length, skipped });
});
async function unsubscribe(req, res) {
  const id = String(req.query.o || req.body?.o || "");
  const o = ID.test(id) ? await store.get("outreach", id) : null;
  if (o?.email) {
    await store.set("optout", o.email, { email: o.email, at: new Date().toISOString() });
    await store.set("outreach", id, { ...o, status: "unsubscribed" });
  }
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Unsubscribed</title><body style="margin:0;background:#140F0C;color:#F2E7D6;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;display:grid;place-items:center;min-height:100vh;text-align:center;padding:24px"><div><h1 style="font-size:24px">You're off the list.</h1><p style="color:#A89887">You won't get any more invitations from Got Anything Stronger?.</p><p><a href="${SITE_URL}" style="color:#E39B37">Back to the site</a></p></div>`);
}
api.get("/unsubscribe", unsubscribe);
api.post("/unsubscribe", express.urlencoded({ extended: false }), unsubscribe);

// ---------- Member headshots ----------
// The browser crops and resizes to a 400x400 JPEG before upload; stored in the database, served to members only.
api.post("/photo", async (req, res) => {
  const u = await who(req); if (!u.member) return res.status(403).json({ error: "not_granted" });
  const prev = (await store.get("members", u.uid)) || {};
  if (req.body?.remove) {
    await store.del("photos", u.uid);
    const { photoUrl, ...rest } = prev; await store.set("members", u.uid, rest);
    return res.json({ ok: true });
  }
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(req.body?.data || ""));
  if (!m) return res.status(400).json({ error: "bad_image" });
  const buf = Buffer.from(m[1], "base64");
  if (buf.length > 600 * 1024) return res.status(413).json({ error: "too_large" });
  if (buf[0] !== 0xff || buf[1] !== 0xd8) return res.status(400).json({ error: "bad_image" });
  await store.set("photos", u.uid, { b64: m[1], at: new Date().toISOString() });
  const photoUrl = `/api/photo/${u.uid}?v=${Date.now().toString(36)}`;
  await store.set("members", u.uid, { ...prev, photoUrl, name: prev.name || "", updatedAt: new Date().toISOString() });
  res.json({ ok: true, photoUrl });
});
api.get("/photo/:id", async (req, res) => {
  const u = await who(req); if (!u.member) return res.status(403).end();
  const id = String(req.params.id || ""); if (!ID.test(id)) return res.status(400).end();
  const p = await store.get("photos", id); if (!p?.b64) return res.status(404).end();
  res.setHeader("Content-Type", "image/jpeg"); res.setHeader("Cache-Control", "private, max-age=31536000, immutable");
  res.send(Buffer.from(p.b64, "base64"));
});

// ---------- Spotlight decks ----------
// A host uploads a .pptx (or .pdf) for a call. LibreOffice turns it into a PDF, pdftoppm turns each page
// into a 1920-wide JPEG, and the slides are stored in the database. The screen shows them during the Spotlight.
// sessions/<id>.deck = {name, count, v, at}. Slides: deckSlides/<id>~<n> = {b64}.
const run = (cmd, args, ms) => new Promise((ok, no) => execFile(cmd, args, { timeout: ms, maxBuffer: 8e6 }, (e, out, err) => e ? no(new Error((err || e.message).toString().slice(0, 300))) : ok(out)));
let deckBusy = false;
api.post("/deck/:sid", express.raw({ type: () => true, limit: "80mb" }), async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const sid = String(req.params.sid || ""); if (!ID.test(sid)) return res.status(400).json({ error: "bad_sid" });
  const buf = req.body; if (!Buffer.isBuffer(buf) || buf.length < 100) return res.status(400).json({ error: "no_file" });
  const isPdf = buf.subarray(0, 4).toString() === "%PDF", isZip = buf[0] === 0x50 && buf[1] === 0x4b, isOle = buf[0] === 0xd0 && buf[1] === 0xcf;
  if (!isPdf && !isZip && !isOle) return res.status(400).json({ error: "not_a_deck" });
  if (deckBusy) return res.status(429).json({ error: "busy" });
  deckBusy = true;
  const dir = await mkdtemp(path.join(os.tmpdir(), "gasdeck-"));
  try {
    let pdf = path.join(dir, "deck.pdf");
    if (isPdf) await writeFile(pdf, buf);
    else {
      const src = path.join(dir, "deck." + (isZip ? "pptx" : "ppt")); await writeFile(src, buf);
      await run("soffice", ["--headless", "-env:UserInstallation=file://" + dir + "/lo", "--convert-to", "pdf", "--outdir", dir, src], 180000);
    }
    await run("pdftoppm", ["-jpeg", "-jpegopt", "quality=82", "-scale-to-x", "1920", "-scale-to-y", "-1", "-l", "80", pdf, path.join(dir, "s")], 180000);
    const files = (await readdir(dir)).filter(f => /^s-\d+\.jpg$/.test(f)).sort((a, b) => parseInt(a.slice(2)) - parseInt(b.slice(2)));
    if (!files.length) throw new Error("no slides came out of the file");
    const prev = (await store.get("sessions", sid)) || {};
    for (let i = 0; i < files.length; i++) await store.set("deckSlides", sid + "~" + (i + 1), { b64: (await readFile(path.join(dir, files[i]))).toString("base64") });
    for (let i = files.length + 1; i <= (prev.deck?.count || 0); i++) await store.del("deckSlides", sid + "~" + i);
    const name = String(req.query.name || "Deck").slice(0, 120);
    const deck = { name, count: files.length, v: Date.now().toString(36), at: new Date().toISOString() };
    await store.set("sessions", sid, { ...prev, deck });
    res.json({ ok: true, deck });
  } catch (e) {
    console.warn("Deck conversion failed", e.message);
    res.status(500).json({ error: "convert_failed", detail: /ENOENT/.test(e.message) ? "The converter isn't installed on the server." : e.message.slice(0, 200) });
  } finally { deckBusy = false; rm(dir, { recursive: true, force: true }).catch(() => {}); }
});
api.delete("/deck/:sid", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const sid = String(req.params.sid || ""); if (!ID.test(sid)) return res.status(400).json({ error: "bad_sid" });
  const prev = (await store.get("sessions", sid)) || {};
  for (let i = 1; i <= (prev.deck?.count || 0); i++) await store.del("deckSlides", sid + "~" + i);
  const { deck, ...rest } = prev; await store.set("sessions", sid, rest);
  res.json({ ok: true });
});
api.get("/deck/:sid/:n", async (req, res) => {
  const u = await who(req); if (!u.member && !u.host) return res.status(403).end();
  const sid = String(req.params.sid || ""), n = parseInt(req.params.n, 10);
  if (!ID.test(sid) || !(n >= 1 && n <= 200)) return res.status(400).end();
  const p = await store.get("deckSlides", sid + "~" + n); if (!p?.b64) return res.status(404).end();
  res.setHeader("Content-Type", "image/jpeg"); res.setHeader("Cache-Control", "private, max-age=31536000, immutable");
  res.send(Buffer.from(p.b64, "base64"));
});

// ---------- Send the Morning After notes to everyone marked as attending ----------
api.post("/notes/send", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const sid = String(req.body?.sid || ""); if (!ID.test(sid)) return res.status(400).json({ error: "bad_sid" });
  const n = await store.get("notes", sid); if (!n) return res.status(404).json({ error: "no_notes" });
  if (!mailer) return res.status(409).json({ error: "mail_not_configured" });
  const att = (await store.get("attendance", sid)) || {};
  const emails = new Set();
  for (const id of Object.keys(att.present || {})) { const p = await store.get("people", id); if (p?.email && validEmail(p.email)) emails.add(p.email); }
  for (const h of HOSTS) emails.add(h);
  const sess = (await store.get("sessions", sid)) || { date: sid.replace(/^call-/, "") };
  const day = sess.date ? new Date(sess.date + "T12:00:00").toLocaleDateString("en-CA", { weekday: "long", month: "long", day: "numeric" }) : "";
  const li = arr => (arr || []).map(x => "• " + esc(x)).join("<br>");
  const next = await nextCallLine();
  const paras = [
    n.theme ? `<strong>What we talked about:</strong> ${esc(n.theme)}` : "",
    (n.insights || []).length ? `<strong>Insights</strong><br>${li(n.insights)}` : "",
    (n.opportunities || []).length ? `<strong>Opportunities worth exploring</strong><br>${li(n.opportunities)}` : "",
    n.give ? `<strong>From the give:</strong> ${esc(n.give)}` : "",
    next ? esc(next) + " Vote on the topic you want next on the site." : ""
  ].filter(Boolean);
  let sent = 0;
  for (const to of emails) {
    const ok = await sendMail(to, `The morning after: ${day || "our last call"}`, {
      heading: "The morning after.",
      paras: [`Thanks for pulling up a stool${day ? " on " + esc(day) : ""}. Here's what the room took away. As always, no names.`, ...paras],
      button: { label: "Read it in the members' area", url: SITE_URL + "/#morning-after" }
    }, { replyTo: HOSTS[0] });
    if (ok) sent++;
  }
  await store.set("notes", sid, { ...n, emailedAt: new Date().toISOString(), emailedTo: sent });
  res.json({ ok: true, sent, attendees: Object.keys(att.present || {}).length });
});

// ---------- Automatic call reminders ----------
// Three emails per call, sent by the server on its own (checked every 5 minutes):
//   locked:    3 days before, 9:00 am Eastern. The vote has closed: here's the topic. To every member except "can't make it".
//   daybefore: the day before, 10:00 am Eastern. Zoom link, topic, nudge to vote on next month. To everyone RSVP'd yes or maybe.
//   hour:      one hour before the start. Zoom link. To everyone RSVP'd yes or maybe.
// Each person gets each email once per call (people who RSVP late still get the ones whose window is open).
// The Zoom emails wait until the call has a Zoom link, and the host gets one alert if it's missing.
// The host can switch a stage off for every call, pause one call, preview, send a test or send now from the Back bar.
const TZ = "America/Toronto";
function tzOffsetMin(dt) {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: TZ, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).formatToParts(dt).map(x => [x.type, x.value]));
  return Math.round((Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute) - Math.floor(dt.getTime() / 60000) * 60000) / 60000);
}
function etDate(dateISO, hm) { // Eastern wall time -> Date
  const [y, m, d] = dateISO.split("-").map(Number), [H, M] = String(hm || "00:00").split(":").map(Number);
  const guess = Date.UTC(y, m - 1, d, H, M || 0);
  let t = guess - tzOffsetMin(new Date(guess)) * 60000;
  const off2 = tzOffsetMin(new Date(t)); t = guess - off2 * 60000;
  return new Date(t);
}
const addDaysISO = (iso, n) => { const [y, m, d] = iso.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d + n, 12)).toISOString().slice(0, 10); };
const fmtWhen = dt => dt.toLocaleString("en-CA", { timeZone: TZ, weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }).replace(/\./g, "");
const fmtDay = iso => new Date(iso + "T12:00:00Z").toLocaleDateString("en-CA", { timeZone: "UTC", weekday: "long", month: "long", day: "numeric" });
const fmtShortDay = iso => new Date(iso + "T12:00:00Z").toLocaleDateString("en-CA", { timeZone: "UTC", weekday: "short", month: "short", day: "numeric" }).replace(/\./g, "");
const fmtClock = hm => { const [h, m] = String(hm).split(":").map(Number); return (h % 12 || 12) + ":" + String(m || 0).padStart(2, "0") + " " + (h >= 12 ? "pm" : "am"); };

const STAGES = [
  { key: "locked", label: "Topic locked", desc: "3 days before, 9:00 am", audience: "members", needsZoom: false,
    due: c => etDate(addDaysISO(c.date, -3), "09:00"), graceH: 12 },
  { key: "daybefore", label: "Day before", desc: "Day before, 10:00 am", audience: "going", needsZoom: true,
    due: c => etDate(addDaysISO(c.date, -1), "10:00"), graceH: 14 },
  { key: "hour", label: "One hour before", desc: "1 hour before the start", audience: "going", needsZoom: true,
    due: c => new Date(etDate(c.date, c.start || "16:00").getTime() - 3600e3), graceH: 1 }
];
const stageEnd = (s, c) => { const start = etDate(c.date, c.start || "16:00"); const e = new Date(s.due(c).getTime() + s.graceH * 3600e3); return e < start ? e : start; };
const crId = (sid, key) => `${sid}~${key}`;

async function rankedTopics() {
  const counts = {};
  for (const r of await store.list("votes")) for (const t of (r.data?.topics || [])) counts[t] = (counts[t] || 0) + 1;
  return (await store.list("topics")).map(r => ({ id: r.id, ...r.data, votes: counts[r.id] || 0 }))
    .filter(t => t.status !== "explored" && t.title).sort((a, b) => b.votes - a.votes || String(a.createdAt || "").localeCompare(String(b.createdAt || "")));
}
async function upcomingCalls(n = 2) {
  const calls = await scheduleAhead(n + 1);
  const saved = await store.list("sessions");
  const now = Date.now();
  return calls.filter(c => etDate(c.date, c.end || "17:30").getTime() > now).slice(0, n).map(c => {
    const s = saved.find(r => r.data?.date === c.date);
    return { ...c, sid: s ? s.id : "call-" + c.date, topic: c.theme || c.likely || "", zoom: /^https:\/\//.test(c.zoom || "") ? c.zoom : "" };
  });
}
// Everyone on the member list (plus hosts) with name and RSVP for a call
async function audienceFor(call) {
  const people = new Map();
  for (const e of HOSTS) people.set(uidFor(e), { email: e });
  for (const r of await store.list("allowed")) if (validEmail(r.id)) people.set(uidFor(r.id), { email: r.id, name: r.data?.name || "" });
  const rsvps = new Map((await store.list("rsvps")).map(r => [r.id, r.data?.map?.[call.sid] || null]));
  const members = new Map((await store.list("members")).map(r => [r.id, r.data || {}]));
  return [...people].map(([uid, p]) => ({ uid, email: p.email, name: members.get(uid)?.name || p.name || "", rsvp: rsvps.get(uid) || null }));
}
const audienceOf = (stage, all) => all.filter(p => stage.audience === "going" ? (p.rsvp === "yes" || p.rsvp === "maybe") : p.rsvp !== "no");

async function nextMonthLine(call) {
  const ranked = (await rankedTopics()).filter(t => t.title !== call.topic);
  const later = (await upcomingCalls(3)).find(c => c.date > call.date);
  if (!ranked.length) return "";
  const when = later ? fmtShortDay(later.date) : "next month";
  const [a, b] = ranked;
  if (b && a.votes === b.votes) return `<strong>${esc(when)} is still up for grabs.</strong> "${esc(a.title)}" and "${esc(b.title)}" are tied. Vote on what you want to talk about next, or add your own topic.`;
  return `<strong>${esc(when)} is still up for grabs.</strong> "${esc(a.title)}" is leading${b ? `, with "${esc(b.title)}" right behind it` : ""}. Vote on what you want to talk about next, or add your own topic.`;
}
async function signInLink(email, to) {
  const t = crypto.randomBytes(32).toString("base64url");
  await store.putToken(sha(t), email, INVITE_DAYS * 24 * 60);
  return `${SITE_URL}/api/auth/verify?t=${t}&to=${to}`;
}
// "Your host this month: Terry. Dack has the spotlight." Empty when nobody's been assigned.
function hostLine(call) {
  const lead = call.leadHost?.name, segs = call.segHosts || {};
  const parts = [];
  if (lead) parts.push(`<strong>Your host this month:</strong> ${esc(lead)}.`);
  const others = [["spot", "the spotlight"], ["pour", "the main pour"], ["last", "last call"]].filter(([k]) => segs[k]?.name && segs[k].name !== lead);
  for (const [k, label] of others) parts.push(`${esc(segs[k].name)} has ${label}.`);
  return parts.join(" ");
}
// Builds one reminder. withLinks=false for previews (no sign-in tokens created).
async function buildCallReminder(stage, call, person, withLinks = true) {
  const first = (person.name || "").split(/\s+/)[0];
  const when = `${fmtDay(call.date)}, ${fmtClock(call.start || "16:00")} to ${fmtClock(call.end || "17:30")} Eastern`;
  const topic = call.topic ? `"${esc(call.topic)}"` : "the topic the members vote in";
  const rsvpLink = withLinks ? await signInLink(person.email, "tonight") : SITE_URL + "/#tonight";
  const change = `Can't make it anymore? <a href="${rsvpLink}" style="color:#8a6a3a">Update your RSVP</a> so we know how many stools to pull up.`;
  if (stage.key === "locked") {
    const going = person.rsvp === "yes" || person.rsvp === "maybe";
    return {
      subject: `The vote's in: ${call.topic || "next call's topic"}`,
      body: {
        heading: first ? `${first}, the topic is locked.` : "The topic is locked.",
        paras: [
          `The vote has closed for Got Anything Stronger? on <strong>${esc(when)}</strong>.`,
          `<strong>The topic, voted in by the group:</strong> ${topic}.${call.topic ? " Bring a real example if you have one." : ""}`,
          going ? "You're on the list. The Zoom link comes the day before." : "You haven't RSVP'd yet. One tap so we know you're coming, and you'll get the Zoom link the day before."
        ],
        button: going ? null : { label: "I'm in", url: rsvpLink },
        after: going ? [change] : [],
        small: going ? "" : "The button signs you straight in. It works once and lasts 7 days."
      }
    };
  }
  if (stage.key === "daybefore") {
    const next = await nextMonthLine(call);
    return {
      subject: `Tomorrow at ${fmtClock(call.start || "16:00").replace(":00", "")}: ${call.topic || "Got Anything Stronger?"}`,
      body: {
        heading: first ? `See you tomorrow, ${first}.` : "See you tomorrow.",
        paras: [
          `Quick reminder that Got Anything Stronger? is on tomorrow, <strong>${esc(when)}</strong>, on Zoom.`,
          `<strong>This month's topic, voted in by the group:</strong> ${topic}.${call.topic ? " Bring a real example if you have one." : ""}`,
          hostLine(call)
        ].filter(Boolean),
        button: { label: "Join on Zoom", url: call.zoom },
        after: [
          `Or copy this link: <a href="${esc(call.zoom)}" style="color:#8a6a3a;word-break:break-all">${esc(call.zoom)}</a>`,
          next ? next + ` <a href="${SITE_URL}/#tap" style="color:#8a6a3a">Vote on the topics</a>` : "",
          "Coffee, tea or something stronger. See you there.",
          change
        ].filter(Boolean)
      }
    };
  }
  return { // hour
    subject: `We start at ${fmtClock(call.start || "16:00")}: Got Anything Stronger?`,
    body: {
      heading: first ? `${first}, we start in an hour.` : "We start in an hour.",
      paras: [`Got Anything Stronger? starts at <strong>${fmtClock(call.start || "16:00")} Eastern</strong>${call.topic ? `. Today's topic: ${topic}` : ""}.`],
      button: { label: "Join on Zoom", url: call.zoom },
      after: [`Or copy this link: <a href="${esc(call.zoom)}" style="color:#8a6a3a;word-break:break-all">${esc(call.zoom)}</a>`, change]
    }
  };
}
async function crSettings() { return (await store.get("callReminders", "settings")) || { off: {} }; }

// Sends one stage of one call to everyone in its audience who hasn't had it yet. Returns {sent, failed}.
async function sendStage(stage, call, { resend = false, only = null } = {}) {
  const id = crId(call.sid, stage.key);
  const rec = (await store.get("callReminders", id)) || { sentTo: {} };
  const all = await audienceFor(call);
  let list = audienceOf(stage, all);
  if (only) list = list.filter(p => only.includes(p.email));
  if (!resend) list = list.filter(p => !rec.sentTo?.[p.email]);
  let sent = 0, failed = 0;
  for (const p of list) {
    try {
      const { subject, body } = await buildCallReminder(stage, call, p);
      if (!mailer) { console.log(`[call reminder not sent, mail off] ${stage.key} ${call.date} to ${p.email}`); failed++; continue; }
      await sendMail(p.email, subject, body, { replyTo: HOSTS[0], throwOnFail: true });
      rec.sentTo = { ...(rec.sentTo || {}), [p.email]: new Date().toISOString() };
      sent++;
      await store.set("callReminders", id, { ...rec, lastAt: new Date().toISOString(), firstAt: rec.firstAt || new Date().toISOString(), held: null });
    } catch (e) { failed++; console.warn("Call reminder failed", stage.key, p.email, e.message); }
    await sleep(600);
  }
  if (!list.length && !rec.firstAt) await store.set("callReminders", id, { ...rec, checkedAt: new Date().toISOString() });
  return { sent, failed, audience: audienceOf(stage, all).length };
}

let crRunning = false;
async function runCallReminders() {
  if (crRunning) return; crRunning = true;
  try {
    const settings = await crSettings(), now = Date.now();
    for (const call of await upcomingCalls(2)) {
      if (call.remindersOff) continue;
      for (const stage of STAGES) {
        if (settings.off?.[stage.key]) continue;
        const due = stage.due(call).getTime(), end = stageEnd(stage, call).getTime();
        if (now < due || now >= end) continue;
        if (stage.needsZoom && !call.zoom) {
          const id = crId(call.sid, stage.key), rec = (await store.get("callReminders", id)) || { sentTo: {} };
          if (!rec.heldAlertAt) {
            await store.set("callReminders", id, { ...rec, held: "no_zoom", heldAlertAt: new Date().toISOString() });
            await sendMail(ALERT_EMAILS, `Reminder on hold: add the Zoom link for ${fmtShortDay(call.date)}`, {
              heading: "A reminder is waiting on the Zoom link.",
              paras: [`The "${esc(stage.label)}" reminder for the ${esc(fmtDay(call.date))} call is due, but the call has no Zoom link yet. It will go out automatically as soon as you add one in the Back bar, under Calls &amp; notes.`],
              button: { label: "Add the Zoom link", url: SITE_URL + "/#back-bar" }
            });
          }
          continue;
        }
        const r = await sendStage(stage, call);
        if (r.sent) console.log(`Call reminder ${stage.key} for ${call.date}: sent ${r.sent}${r.failed ? ", failed " + r.failed : ""}`);
      }
    }
  } catch (e) { console.warn("Call reminder run failed", e.message); }
  finally { crRunning = false; }
}
if (process.env.CALL_REMINDERS !== "off") { setTimeout(runCallReminders, Number(process.env.CR_FIRST_MS||30000)); setInterval(runCallReminders, 5 * 60000); }

async function findCall(date) { return (await upcomingCalls(3)).find(c => c.date === date) || null; }
api.get("/call-reminders", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const settings = await crSettings(), now = Date.now(), out = [];
  for (const call of await upcomingCalls(2)) {
    const all = await audienceFor(call);
    const stages = [];
    for (const s of STAGES) {
      const rec = (await store.get("callReminders", crId(call.sid, s.key))) || {};
      const aud = audienceOf(s, all), sentN = aud.filter(p => rec.sentTo?.[p.email]).length;
      const due = s.due(call), end = stageEnd(s, call);
      let status = "scheduled";
      if (settings.off?.[s.key] || call.remindersOff) status = "off";
      else if (sentN && sentN >= aud.length) status = "sent";
      else if (sentN) status = now >= end.getTime() ? "sent" : "sending";
      else if (now >= end.getTime()) status = "missed";
      else if (now >= due.getTime() && s.needsZoom && !call.zoom) status = "held";
      else if (now >= due.getTime()) status = "sending";
      else if (s.needsZoom && !call.zoom) status = "needs_zoom";
      stages.push({ key: s.key, label: s.label, desc: s.desc, due: due.toISOString(), dueText: fmtWhen(due), audience: aud.length, sent: sentN, lastAt: rec.lastAt || null, status, audienceLabel: s.audience === "going" ? "RSVP'd yes or maybe" : "All members except can't make it" });
    }
    out.push({ date: call.date, sid: call.sid, start: call.start, end: call.end, topic: call.topic, topicLocked: !!call.theme || now >= etDate(addDaysISO(call.date, -3), "00:00").getTime(), zoom: call.zoom, paused: !!call.remindersOff,
      going: all.filter(p => p.rsvp === "yes").length, maybe: all.filter(p => p.rsvp === "maybe").length, stages });
  }
  res.json({ mail: !!mailer, off: settings.off || {}, calls: out });
});
api.get("/call-reminders/preview", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).end();
  const call = await findCall(String(req.query.date || "")), stage = STAGES.find(s => s.key === req.query.stage);
  if (!call || !stage) return res.status(404).send("Not found");
  const me = (await store.get("members", u.uid)) || {};
  const { subject, body } = await buildCallReminder(stage, { ...call, zoom: call.zoom || "https://zoom.us/j/your-link-goes-here" }, { email: u.email, name: me.name || HOST_NAME, rsvp: "yes" }, false);
  const { html } = renderEmail(body);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html.replace("<body", `<body data-subject="${esc(subject)}"`).replace(/(<table role="presentation" width="100%")/, `<div style="font:14px -apple-system,Segoe UI,Helvetica,Arial,sans-serif;background:#1A0F06;color:#F3E9DC;padding:12px 18px"><b>Subject:</b> ${esc(subject)}</div>$1`));
});
api.post("/call-reminders/send", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  if (!mailer) return res.status(409).json({ error: "mail_not_configured" });
  const call = await findCall(String(req.body?.date || "")), stage = STAGES.find(s => s.key === req.body?.stage);
  if (!call || !stage) return res.status(404).json({ error: "not_found" });
  if (stage.needsZoom && !call.zoom) return res.status(409).json({ error: "no_zoom" });
  if (req.body?.test) {
    const me = (await store.get("members", u.uid)) || {};
    const { subject, body } = await buildCallReminder(stage, call, { email: u.email, name: me.name || "", rsvp: "yes" });
    await sendMail(u.email, "[Test] " + subject, body, { throwOnFail: true }).catch(() => null);
    return res.json({ ok: true, sent: 1, test: true });
  }
  const r = await sendStage(stage, call, { resend: !!req.body?.resend });
  res.json({ ok: true, ...r });
});
api.post("/call-reminders/settings", async (req, res) => {
  const u = await who(req); if (!u.host) return res.status(403).json({ error: "not_granted" });
  const s = await crSettings(), off = { ...(s.off || {}) };
  for (const st of STAGES) if (typeof req.body?.off?.[st.key] === "boolean") off[st.key] = req.body.off[st.key];
  await store.set("callReminders", "settings", { ...s, off });
  if (typeof req.body?.paused === "boolean" && /^\d{4}-\d{2}-\d{2}$/.test(req.body?.date || "")) {
    const call = await findCall(req.body.date);
    if (call) { const prev = (await store.get("sessions", call.sid)) || { date: call.date, start: call.start || "16:00", end: call.end || "17:30" }; await store.set("sessions", call.sid, { ...prev, remindersOff: req.body.paused }); }
  }
  res.json({ ok: true });
});

app.use("/api", api);
// Local testing convenience: serve the site too. On App Platform the static site component serves it.
if (process.env.SERVE_STATIC) app.use(express.static(process.env.SERVE_STATIC));
app.listen(PORT, () => console.log("API listening on", PORT));
