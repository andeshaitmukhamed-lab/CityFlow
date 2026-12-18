// CityFlow: өз серверің. Тек Node.js 22+ керек, сыртқы пакет жоқ (SQLite Node ішінде).
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import * as H from "./handlers.ts";
import { handleRest } from "./rest.ts";
import seed from "./seed.json";

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), "data");
const PUBLIC = process.env.PUBLIC_DIR || path.join(process.cwd(), "public");
fs.mkdirSync(DATA_DIR, { recursive: true });
const FILES = path.join(DATA_DIR, "files");
fs.mkdirSync(FILES, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, "cityflow.db"));
db.exec(`
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL, svc TEXT, salt TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (login TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attachments (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, user_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK (id = 1), rev INTEGER NOT NULL, data TEXT NOT NULL);
`);

const q = (sql: string) => db.prepare(sql);
const store: H.Store = {
  async getUserByLogin(l) { return (q("SELECT * FROM users WHERE login = ?").get(l) as any) ?? null; },
  async getUserById(id) { return (q("SELECT * FROM users WHERE id = ?").get(id) as any) ?? null; },
  async insertUser(u) { q("INSERT OR IGNORE INTO users (id, login, name, role, svc, salt, hash) VALUES (?, ?, ?, ?, ?, ?, ?)").run(u.id, u.login, u.name, u.role, u.svc, u.salt, u.hash); },
  async createSession(h, uid, exp) {
    q("DELETE FROM sessions WHERE expires < ?").run(Date.now());
    q("INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)").run(h, uid, exp);
  },
  async getSession(h) { return (q("SELECT user_id, expires FROM sessions WHERE token = ?").get(h) as any) ?? null; },
  async deleteSession(h) { q("DELETE FROM sessions WHERE token = ?").run(h); },
  async getAttempts(l) { return (q("SELECT n, until FROM login_attempts WHERE login = ?").get(l) as any) ?? null; },
  async setAttempts(l, n, u) { q("INSERT INTO login_attempts (login, n, until) VALUES (?, ?, ?) ON CONFLICT(login) DO UPDATE SET n = excluded.n, until = excluded.until").run(l, n, u); },
  async clearAttempts(l) { q("DELETE FROM login_attempts WHERE login = ?").run(l); },
  async getState() { return (q("SELECT rev, data FROM app_state WHERE id = 1").get() as any) ?? null; },
  async initState(d) { q("INSERT OR IGNORE INTO app_state (id, rev, data) VALUES (1, 1, ?)").run(d); },
  async casState(b, d) { return Number(q("UPDATE app_state SET rev = ?, data = ? WHERE id = 1 AND rev = ?").run(b + 1, d, b).changes) > 0; },
  async insertAttachment(a, bytes) {
    fs.writeFileSync(path.join(FILES, a.id), bytes, { mode: 0o600 });
    q("INSERT INTO attachments (id, owner_id, mime, size, created) VALUES (?, ?, ?, ?, ?)").run(a.id, a.owner_id, a.mime, a.size, Date.now());
  },
  async getAttachment(id) { return (q("SELECT id, owner_id, mime, size FROM attachments WHERE id = ?").get(id) as any) ?? null; },
  async readAttachment(id) {
    if (!/^[0-9a-f]{32}$/.test(id)) return null;
    try { return new Uint8Array(fs.readFileSync(path.join(FILES, id))); } catch { return null; }
  },
  async countAttachments(o) { return Number((q("SELECT COUNT(*) AS n FROM attachments WHERE owner_id = ?").get(o) as any).n); },
  async listUsers() { return q("SELECT * FROM users ORDER BY role, login").all() as any; },
  async updateUser(id, role, svc) {
    q("UPDATE users SET role = ?, svc = ? WHERE id = ?").run(role, svc, id);
    q("DELETE FROM sessions WHERE user_id = ?").run(id);
  },
  async addAudit(uid, action, detail, now) { q("INSERT INTO audit (t, user_id, action, detail) VALUES (?, ?, ?, ?)").run(now, uid, action, String(detail).slice(0, 200)); },
  async listAudit(n) { return q("SELECT t, user_id, action, detail FROM audit ORDER BY id DESC LIMIT ?").all(n) as any; },
  async forceState(d) {
    const cur = q("SELECT rev FROM app_state WHERE id = 1").get() as any;
    const rev = (cur?.rev ?? 0) + 1;
    q("INSERT INTO app_state (id, rev, data) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET rev = excluded.rev, data = excluded.data").run(rev, d);
    return rev;
  },
};

const appHtml = fs.readFileSync(path.join(PUBLIC, "app.html"), "utf8");
const loginHtml = fs.readFileSync(path.join(PUBLIC, "login.html"), "utf8");
const registerHtml = fs.readFileSync(path.join(PUBLIC, "register.html"), "utf8");
const SECURE = process.env.COOKIE_SECURE !== "false"; // http://localhost үшін COOKIE_SECURE=false

const SEC: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "same-origin",
  "strict-transport-security": "max-age=15552000",
};

async function route(req: Request): Promise<Response> {
  const p = new URL(req.url).pathname, now = Date.now();
  if (p === "/healthz") return new Response("ok");
  const rest = await handleRest(req, store, seed as any, now);
  if (rest) return rest;
  if (p === "/api/register") return H.handleRegister(req, store, now);
  if (p === "/api/users" || p.startsWith("/api/users/") || p === "/api/audit") return H.handleUsers(req, store, now);
  if (p === "/api/login") return H.handleLogin(req, store, now);
  if (p === "/api/logout") return H.handleLogout(req, store);
  if (p === "/api/me") return H.handleMe(req, store, now);
  if (p === "/api/state") return req.method === "POST" ? H.handleStatePost(req, store, seed as any, now) : H.handleStateGet(req, store, seed as any, now);
  if (p === "/api/reset") return H.handleReset(req, store, seed as any, now);
  if (p === "/app") return H.handleApp(req, store, now, appHtml);
  if (p === "/" || p === "/index.html") return new Response(loginHtml, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  if (p === "/register") return new Response(registerHtml, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  if (p === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n", { headers: { "content-type": "text/plain" } });
  return new Response("Бет табылмады", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
}

const server = http.createServer(async (rq, rs) => {
  try {
    const proto = (rq.headers["x-forwarded-proto"] as string) || "http";
    const url = `${proto}://${rq.headers.host || "localhost"}${rq.url}`;
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of rq) { size += (c as Buffer).length; if (size > (rq.url === '/api/photos' ? 5_600_000 : 700_000)) { rs.writeHead(413).end(); return; } chunks.push(c as Buffer); }
    const hasBody = !["GET", "HEAD"].includes(rq.method!);
    const hdrs = { ...rq.headers } as Record<string, any>;
    delete hdrs["x-cf-ip"];
    hdrs["x-cf-ip"] = process.env.TRUST_PROXY === "1" ? String(rq.headers["x-forwarded-for"] || rq.socket.remoteAddress).split(",")[0].trim() : rq.socket.remoteAddress || "unknown";
    const req = new Request(url, { method: rq.method, headers: hdrs, body: hasBody ? Buffer.concat(chunks) : undefined });
    const res = await route(req);
    const h: Record<string, string> = {};
    res.headers.forEach((v, k) => (h[k] = v));
    if (!SECURE && h["set-cookie"]) h["set-cookie"] = h["set-cookie"].replace("; Secure", "");
    Object.assign(h, SEC);
    rs.writeHead(res.status, h);
    rs.end(Buffer.from(await res.arrayBuffer()));
  } catch (e) {
    console.error(e);
    rs.writeHead(500, { "content-type": "application/json" }).end(JSON.stringify({ ok: false, code: "server_error" }));
  }
});
server.listen(PORT, () => console.log(`CityFlow http://localhost:${PORT}`));
