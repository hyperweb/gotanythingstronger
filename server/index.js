// Got Anything Stronger? API: documents, access rules, email-link sign-in.
// Runs on a DigitalOcean droplet (or App Platform) with Postgres.
// Without DATABASE_URL it falls back to an in-memory store (local testing only).
import express from "express";
import crypto from "node:crypto";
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
  if (!email) return { uid: null, email: null, host: false, member: false, vid };
  const host = HOSTS.includes(email);
  const member = host || !!(await store.get("allowed", email));
  return { uid: uidFor(email), email, host, member, vid };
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
    case "sessions": case "notes": case "nomStatus": case "seatStatus": case "allowed": case "asks": case "attendance": case "runNotes": case "topicPrep": return u.host;
    case "topics":
      if (op === "create") return u.member && typeof next?.title === "string" && next.title.length <= 140;
      return u.host;
    case "votes": { // anyone can vote: members under their member id, visitors under their anonymous voter id
      const mine = own || (!!u.vid && id === u.vid);
      return mine && (op === "delete" || (Array.isArray(next?.topics) && next.topics.length <= 50 && next.topics.every(t => typeof t === "string" && t.length <= 60)));
    }
    case "members": return op === "delete" ? u.host : own;
    case "rsvps": case "bookings": case "nominations": return own;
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
  const strip = t => String(t).replace(/<br\s*\/?>/g, "\n").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'");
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
  if (!canWrite(u, p.col, p.id, next, prev, prev == null ? "create" : "update")) return res.status(403).json({ error: "not_granted" });
  if (p.col === "votes" && p.id.startsWith("v_")) { // slow down vote stuffing from one connection
    if (limited(req, "vote", 120, 60 * 60000)) return res.status(429).json({ error: "rate_limited" });
    if (prev == null && limited(req, "voter", 10, 24 * 60 * 60000)) return res.status(429).json({ error: "rate_limited" });
  }
  await store.set(p.col, p.id, next); res.json({ ok: true });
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

app.use("/api", api);
// Local testing convenience: serve the site too. On App Platform the static site component serves it.
if (process.env.SERVE_STATIC) app.use(express.static(process.env.SERVE_STATIC));
app.listen(PORT, () => console.log("API listening on", PORT));
