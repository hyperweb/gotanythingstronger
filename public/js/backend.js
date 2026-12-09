// Connects the page to the Got Anything Stronger? API on the same domain.
// Exposes the small db/user/auth API the page code uses (window.claude.use(name)).
(function () {
  const POLL_MS = 5000;
  const json = (url, opt) => fetch(url, Object.assign({ credentials: "same-origin", headers: { "Content-Type": "application/json" } }, opt)).then(async r => {
    const body = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(body.error || r.statusText); e.code = body.error || String(r.status); throw e; }
    return body;
  });

  // Live collections: one poller fetches every watched collection together
  const watchers = new Map(); // col -> Set(callback)
  const last = new Map();     // col -> json string
  let timer = null;
  async function poll() {
    clearTimeout(timer);
    const cols = [...watchers.keys()];
    if (cols.length) {
      try {
        const out = await json("/api/batch?cols=" + encodeURIComponent(cols.join(",")));
        for (const c of cols) {
          const rows = out[c] || [], key = JSON.stringify(rows);
          if (last.get(c) === key) continue;
          last.set(c, key);
          const docs = rows.map(r => ({ id: r.id, exists: true, data: () => r.data }));
          const snap = { docs, size: docs.length, empty: !docs.length, docChanges: () => [], metadata: {} };
          (watchers.get(c) || []).forEach(f => { try { f(snap); } catch (e) { console.error(e); } });
        }
      } catch (e) { console.warn("Refresh failed", e.message); }
    }
    timer = setTimeout(poll, document.hidden ? POLL_MS * 4 : POLL_MS);
  }
  const refreshSoon = () => { last.clear(); setTimeout(poll, 50); };
  window.__gasRefresh = refreshSoon;
  document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

  const write = (path, op, data) => json("/api/doc", { method: "POST", body: JSON.stringify({ path, op, data }) }).then(r => { refreshSoon(); return r; });
  function mkDoc(path) {
    const id = path.split("/").pop();
    return {
      id, path,
      get: () => json("/api/doc?path=" + encodeURIComponent(path)).then(r => ({ id: r.id, exists: r.exists, data: () => r.data })),
      set: d => write(path, "set", d),
      update: d => write(path, "update", d),
      delete: () => write(path, "delete")
    };
  }
  function mkCol(col) {
    return {
      path: col,
      doc: id => mkDoc(col + "/" + (id || Math.random().toString(36).slice(2))),
      add: d => write(col, "add", d).then(r => mkDoc(col + "/" + r.id)),
      onSnapshot: (next) => {
        if (!watchers.has(col)) watchers.set(col, new Set());
        watchers.get(col).add(next); last.delete(col); setTimeout(poll, 0);
        return () => watchers.get(col).delete(next);
      }
    };
  }
  const db = { doc: mkDoc, collection: mkCol };

  const meP = json("/api/me").catch(() => ({ uid: null, email: null, host: false, owner: false, member: false, vid: null }));
  const user = {
    id: async () => (await meP).uid,
    me: async () => { const m = await meP; return { id: m.uid, name: m.email ? m.email.split("@")[0] : "", email: m.email }; },
    canEdit: async () => (await meP).host, isOwner: async () => !!(await meP).owner,
    isMember: async () => (await meP).member,
    voterId: async () => { const m = await meP; return m.member ? m.uid : m.vid; },
    can: async () => !!(await meP).uid,
    profiles: async () => ({})
  };
  let myEmail = null; meP.then(m => { myEmail = m.email; });
  const auth = {
    email: () => myEmail,
    sendLink: addr => json("/api/auth/link", { method: "POST", body: JSON.stringify({ email: addr.trim().toLowerCase() }) }),
    signOut: () => json("/api/auth/logout", { method: "POST" }).finally(() => window.location.reload())
  };
  // Can't reach the API at all? Report no database so the page explains it.
  const apiUp = json("/api/health").then(() => true).catch(() => false);
  window.__gasResolve({ use: async name => {
    if (!(await apiUp)) return name === "config" ? {} : null;
    await meP;
    return ({ db, user, auth, config: {} })[name] || null;
  } });
})();
