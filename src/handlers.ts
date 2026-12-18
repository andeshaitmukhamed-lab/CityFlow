// Request handlers, independent of Cloudflare so they can be tested in Node.
import {
  DEMO_USERS, authorize, hashPassword, randomHex, readCookie, safeEqual, sha256Hex, shiftSeed, validateShape,
  type Rec,
} from "./core.ts";

export type UserRow = { id: string; login: string; name: string; role: string; svc: string | null; salt: string; hash: string };

export interface Store {
  getUserByLogin(login: string): Promise<UserRow | null>;
  getUserById(id: string): Promise<UserRow | null>;
  insertUser(u: UserRow): Promise<void>;
  createSession(tokenHash: string, userId: string, expires: number): Promise<void>;
  getSession(tokenHash: string): Promise<{ user_id: string; expires: number } | null>;
  deleteSession(tokenHash: string): Promise<void>;
  getAttempts(login: string): Promise<{ n: number; until: number } | null>;
  setAttempts(login: string, n: number, until: number): Promise<void>;
  clearAttempts(login: string): Promise<void>;
  getState(): Promise<{ rev: number; data: string } | null>;
  initState(data: string): Promise<void>;
  casState(baseRev: number, data: string): Promise<boolean>;
  forceState(data: string): Promise<number>;
  insertAttachment(a: { id: string; owner_id: string; mime: string; size: number }, bytes: Uint8Array): Promise<void>;
  getAttachment(id: string): Promise<{ id: string; owner_id: string; mime: string; size: number } | null>;
  readAttachment(id: string): Promise<Uint8Array | null>;
  countAttachments(ownerId: string): Promise<number>;
  listUsers(): Promise<UserRow[]>;
  updateUser(id: string, role: string, svc: string | null): Promise<void>;
  addAudit(userId: string | null, action: string, detail: string, now: number): Promise<void>;
  listAudit(limit: number): Promise<{ t: number; user_id: string | null; action: string; detail: string }[]>;
}

const COOKIE = "cf_session";
const MAX_AGE = 12 * 3600;
const MAX_BODY = 600_000;

export function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra },
  });
}

export function sameOrigin(req: Request): boolean {
  const o = req.headers.get("origin");
  if (!o) return true;
  try {
    return new URL(o).host === new URL(req.url).host;
  } catch {
    return false;
  }
}

export async function readJson(req: Request): Promise<Rec | null> {
  const len = Number(req.headers.get("content-length") || 0);
  if (len > MAX_BODY) return null;
  const text = await req.text();
  if (text.length > MAX_BODY) return null;
  try {
    const v = JSON.parse(text || "{}");
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}

export async function currentUser(req: Request, store: Store, now: number): Promise<UserRow | null> {
  const token = readCookie(req.headers.get("cookie"), COOKIE);
  if (!token || token.length < 32 || token.length > 128) return null;
  const sess = await store.getSession(await sha256Hex(token));
  if (!sess || sess.expires < now) return null;
  return store.getUserById(sess.user_id);
}

export async function ensureDemoUser(store: Store, login: string): Promise<UserRow | null> {
  const existing = await store.getUserByLogin(login);
  if (existing) return existing;
  const d = DEMO_USERS.find((u) => u.login === login);
  if (!d) return null;
  const salt = randomHex(16);
  const row: UserRow = { id: d.id, login: d.login, name: d.name, role: d.role, svc: d.svc, salt, hash: await hashPassword(d.pass, salt) };
  await store.insertUser(row);
  return (await store.getUserByLogin(login)) ?? row;
}

const DUMMY_SALT = "00112233445566778899aabbccddeeff";

export async function handleLogin(req: Request, store: Store, now: number): Promise<Response> {
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const body = await readJson(req);
  const login = String(body?.login ?? "").trim().toLowerCase().slice(0, 40);
  const password = String(body?.password ?? "").slice(0, 100);
  if (!login || !password) return json({ ok: false, code: "missing" }, 400);

  const att = await store.getAttempts(login);
  if (att && att.until > now) return json({ ok: false, code: "locked", retryAfter: Math.ceil((att.until - now) / 1000) }, 429);

  const user = await ensureDemoUser(store, login);
  const computed = await hashPassword(password, user ? user.salt : DUMMY_SALT);
  const ok = !!user && safeEqual(computed, user.hash);
  if (!ok) {
    const n = (att?.n ?? 0) + 1;
    await store.setAttempts(login, n >= 5 ? 0 : n, n >= 5 ? now + 60_000 : 0);
    if (n >= 5) await store.addAudit(user?.id ?? null, "login_locked", login, now);
    return json({ ok: false, code: "bad_credentials" }, 401);
  }
  await store.clearAttempts(login);
  await store.addAudit(user.id, "login", user.role, now);
  const token = randomHex(32);
  await store.createSession(await sha256Hex(token), user.id, now + MAX_AGE * 1000);
  return json({ ok: true, role: user.role, name: user.name }, 200, {
    "set-cookie": `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE}`,
  });
}

export async function handleLogout(req: Request, store: Store): Promise<Response> {
  if (!sameOrigin(req)) return json({ ok: false }, 403);
  const token = readCookie(req.headers.get("cookie"), COOKIE);
  if (token) await store.deleteSession(await sha256Hex(token));
  return json({ ok: true }, 200, { "set-cookie": `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
}

export async function handleMe(req: Request, store: Store, now: number): Promise<Response> {
  const u = await currentUser(req, store, now);
  if (!u) return json({ ok: false }, 401);
  return json({ ok: true, role: u.role, name: u.name });
}

export async function loadState(store: Store, seed: Rec, now: number): Promise<{ rev: number; data: Rec }> {
  let st = await store.getState();
  if (!st) {
    await store.initState(JSON.stringify(shiftSeed(seed, now)));
    st = await store.getState();
  }
  return { rev: st!.rev, data: JSON.parse(st!.data) };
}

export async function handleStateGet(req: Request, store: Store, seed: Rec, now: number): Promise<Response> {
  const u = await currentUser(req, store, now);
  if (!u) return json({ ok: false }, 401);
  const st = await loadState(store, seed, now);
  const since = new URL(req.url).searchParams.get("since");
  if (since !== null && Number(since) === st.rev) return json({ ok: true, rev: st.rev, data: null });
  return json({ ok: true, rev: st.rev, data: st.data });
}

export async function handleStatePost(req: Request, store: Store, seed: Rec, now: number): Promise<Response> {
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const u = await currentUser(req, store, now);
  if (!u) return json({ ok: false }, 401);
  const body = await readJson(req);
  if (!body || typeof body.baseRev !== "number") return json({ ok: false, code: "bad_request" }, 400);
  const st = await loadState(store, seed, now);
  if (body.baseRev !== st.rev) return json({ ok: false, code: "conflict", rev: st.rev, data: st.data }, 409);
  const why = authorize({ id: u.id, role: u.role, svc: u.svc }, st.data, body.data as Rec);
  if (why) return json({ ok: false, code: why }, why === "bad_shape" ? 400 : 403);
  const known = new Set<number>(st.data.reqs.map((r: Rec) => r.id));
  for (const r of (body.data as Rec).reqs) {
    if (known.has(r.id)) continue;
    if (r.photoId === undefined) { r.photo = false; continue; }
    const att = typeof r.photoId === "string" && /^[0-9a-f]{32}$/.test(r.photoId) ? await store.getAttachment(r.photoId) : null;
    if (!att || att.owner_id !== u.id) return json({ ok: false, code: "forbidden" }, 403);
    r.photo = true;
  }
  const keep: Rec = {};
  for (const k of ["reqs", "nextId", "createdN", "createdByCat", "resolvedN"]) keep[k] = (body.data as Rec)[k];
  const okw = await store.casState(st.rev, JSON.stringify(keep));
  if (okw) {
    const prev = new Map<number, string>(st.data.reqs.map((r: Rec) => [r.id, r.status]));
    for (const r of keep.reqs as Rec[]) {
      if (!prev.has(r.id)) await store.addAudit(u.id, "request_created", "№" + r.id, now);
      else if (prev.get(r.id) !== r.status) await store.addAudit(u.id, "status", `№${r.id}: ${prev.get(r.id)} → ${r.status}`, now);
    }
  }
  if (!okw) {
    const again = await loadState(store, seed, now);
    return json({ ok: false, code: "conflict", rev: again.rev, data: again.data }, 409);
  }
  return json({ ok: true, rev: st.rev + 1 });
}

export async function handleReset(req: Request, store: Store, seed: Rec, now: number): Promise<Response> {
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const u = await currentUser(req, store, now);
  if (!u) return json({ ok: false }, 401);
  if (u.role !== "admin") return json({ ok: false, code: "forbidden" }, 403);
  const data = shiftSeed(seed, now);
  if (validateShape(data)) return json({ ok: false }, 500);
  const rev = await store.forceState(JSON.stringify(data));
  await store.addAudit(u.id, "reset", "demo data", now);
  return json({ ok: true, rev, data });
}

export async function handleApp(req: Request, store: Store, now: number, html: string): Promise<Response> {
  const u = await currentUser(req, store, now);
  if (!u) return new Response(null, { status: 302, headers: { location: "/", "cache-control": "no-store" } });
  const session = JSON.stringify({ uid: u.id, role: u.role, svc: u.svc, name: u.name, login: u.login }).replace(/</g, "\\u003c");
  return new Response(html.replace("__SESSION__", () => session), {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

/* ---------- Тіркелу (тұрғын) ---------- */
export async function handleRegister(req: Request, store: Store, now: number): Promise<Response> {
  if (req.method !== "POST") return json({ ok: false }, 405);
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const ip = req.headers.get("x-cf-ip") || "unknown";
  const key = "reg:" + ip;
  const att = await store.getAttempts(key);
  if (att && att.until > now && att.n >= 10) return json({ ok: false, code: "rate_limited" }, 429);
  const body = await readJson(req);
  if (!body) return json({ ok: false, code: "bad_request" }, 400);
  const login = String(body.login ?? "").trim().toLowerCase();
  const name = String(body.name ?? "").trim().replace(/\s+/g, " ");
  const password = String(body.password ?? "");
  const fields: Record<string, string> = {};
  if (!/^[a-z0-9_]{3,24}$/.test(login)) fields.login = "3–24 таңба: латын әріптері, сандар немесе _";
  if (name.length < 2 || name.length > 40) fields.name = "Атыңызды 2–40 таңбамен жазыңыз";
  if (password.length < 8 || password.length > 64 || !/[A-Za-zА-Яа-яӘәҒғҚқҢңӨөҰұҮүІіҺһ]/.test(password) || !/[0-9]/.test(password))
    fields.password = "Кемінде 8 таңба, әріп пен сан болуы керек";
  if (Object.keys(fields).length) return json({ ok: false, code: "validation", fields }, 400);
  if (DEMO_USERS.some((d) => d.login === login) || (await store.getUserByLogin(login))) return json({ ok: false, code: "taken", fields: { login: "Бұл логин бос емес" } }, 409);
  const stillOpen = att && att.until > now;
  await store.setAttempts(key, stillOpen ? att!.n + 1 : 1, stillOpen ? att!.until : now + 3600_000);
  const salt = randomHex(16);
  const id = "r" + randomHex(6);
  await store.insertUser({ id, login, name, role: "resident", svc: null, salt, hash: await hashPassword(password, salt) });
  await store.addAudit(id, "register", login, now);
  return json({ ok: true }, 201);
}

/* ---------- Әкімші: пайдаланушылар мен журнал ---------- */
const ROLES = ["resident", "employee", "admin"];
const SVC_IDS = ["light", "road", "green", "emerg", "water"];

export async function handleUsers(req: Request, store: Store, now: number): Promise<Response> {
  const u = await currentUser(req, store, now);
  if (!u) return json({ ok: false, code: "unauthorized" }, 401);
  if (u.role !== "admin") return json({ ok: false, code: "forbidden" }, 403);
  const url = new URL(req.url);
  if (url.pathname === "/api/audit") {
    const rows = await store.listAudit(40);
    const users = new Map((await store.listUsers()).map((x) => [x.id, x.name]));
    return json({ ok: true, items: rows.map((r) => ({ t: r.t, user: r.user_id ? users.get(r.user_id) ?? r.user_id : "", action: r.action, detail: r.detail })) });
  }
  if (req.method === "GET") {
    for (const d of DEMO_USERS) await ensureDemoUser(store, d.login);
    const rows = await store.listUsers();
    return json({ ok: true, items: rows.map((x) => ({ id: x.id, login: x.login, name: x.name, role: x.role, svc: x.svc, me: x.id === u.id })) });
  }
  const m = url.pathname.match(/^\/api\/users\/([A-Za-z0-9-]+)$/);
  if (m && req.method === "PATCH") {
    if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
    const body = await readJson(req);
    const role = String(body?.role ?? "");
    const svc = body?.svc ? String(body.svc) : null;
    if (!ROLES.includes(role) || (role === "employee" && (!svc || !SVC_IDS.includes(svc)))) return json({ ok: false, code: "validation" }, 400);
    if (m[1] === u.id) return json({ ok: false, code: "self" }, 409);
    const target = await store.getUserById(m[1]);
    if (!target) return json({ ok: false, code: "not_found" }, 404);
    await store.updateUser(target.id, role, role === "employee" ? svc : null);
    await store.addAudit(u.id, "role_change", `${target.login}: ${target.role} → ${role}${role === "employee" ? " (" + svc + ")" : ""}`, now);
    return json({ ok: true });
  }
  return json({ ok: false, code: "not_found" }, 404);
}
