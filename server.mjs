// src/server.ts
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

// src/core.ts
var DEMO_USERS = [
  { id: "u1", login: "turgyn", name: "\u0414\u04D9\u0443\u0440\u0435\u043D \u041A.", role: "resident", svc: null, pass: "Turgyn#2026" },
  { id: "u2", login: "test", name: "\u0421\u044B\u043D\u0430\u049B \u0442\u04B1\u0440\u0493\u044B\u043D", role: "resident", svc: null, pass: "Test#2026" },
  { id: "e-light", login: "gulnar", name: "\u0413\u04AF\u043B\u043D\u04D9\u0440", role: "employee", svc: "light", pass: "Qyzmet#2026" },
  { id: "e-road", login: "ermek", name: "\u0415\u0440\u043C\u0435\u043A", role: "employee", svc: "road", pass: "Qyzmet#2026" },
  { id: "e-green", login: "serik", name: "\u0421\u0435\u0440\u0456\u043A", role: "employee", svc: "green", pass: "Qyzmet#2026" },
  { id: "e-emerg", login: "bauyrzhan", name: "\u0411\u0430\u0443\u044B\u0440\u0436\u0430\u043D", role: "employee", svc: "emerg", pass: "Qyzmet#2026" },
  { id: "e-water", login: "nurlan", name: "\u041D\u04B1\u0440\u043B\u0430\u043D", role: "employee", svc: "water", pass: "Qyzmet#2026" },
  { id: "a1", login: "akimshi", name: "\u04D8\u043A\u0456\u043C\u0448\u0456", role: "admin", svc: null, pass: "Akimshi#2026" }
];
var ITER = 5e4;
var enc = new TextEncoder();
function bytesToHex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
function hexToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function randomHex(n) {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(n)));
}
async function hashPassword(pw, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations: ITER },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}
async function sha256Hex(s) {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function readCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
function shiftSeed(seed, now) {
  const d = JSON.parse(JSON.stringify(seed));
  for (const r of d.reqs) {
    r.created += now;
    r.updated += now;
    for (const h of r.hist) h.t += now;
    for (const n of r.notes) n.t += now;
  }
  return d;
}
var TRANSITIONS = {
  admin: ["NEW>REVIEW", "REVIEW>ACCEPTED", "REVIEW>REJECTED"],
  employee: ["ACCEPTED>IN_PROGRESS", "IN_PROGRESS>DONE"]
};
function sameWithout(a, b, skip) {
  const ks = /* @__PURE__ */ new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of ks) {
    if (skip.includes(k)) continue;
    if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) return false;
  }
  return true;
}
function validateShape(d) {
  if (!d || typeof d !== "object") return "bad_shape";
  if (!Array.isArray(d.reqs) || d.reqs.length > 1e3) return "bad_shape";
  if (typeof d.nextId !== "number" || typeof d.createdN !== "number" || typeof d.resolvedN !== "number") return "bad_shape";
  if (!d.createdByCat || typeof d.createdByCat !== "object") return "bad_shape";
  const seen = /* @__PURE__ */ new Set();
  for (const r of d.reqs) {
    if (!r || typeof r.id !== "number" || seen.has(r.id)) return "bad_shape";
    seen.add(r.id);
    if (typeof r.owner !== "string" || typeof r.status !== "string") return "bad_shape";
  }
  return null;
}
function authorize(user, oldD, newD) {
  const bad = validateShape(newD);
  if (bad) return bad;
  const before = /* @__PURE__ */ new Map();
  for (const r of oldD.reqs) before.set(r.id, r);
  const after = /* @__PURE__ */ new Set();
  for (const r of newD.reqs) after.add(r.id);
  for (const id of before.keys()) if (!after.has(id)) return "forbidden";
  if (newD.nextId < oldD.nextId) return "forbidden";
  for (const r of newD.reqs) {
    const o = before.get(r.id);
    if (!o) {
      if (r.status !== "NEW" || r.svc) return "forbidden";
      if (user.role === "resident" && r.owner === user.id) continue;
      if (user.role === "admin") continue;
      return "forbidden";
    }
    if (JSON.stringify(o) === JSON.stringify(r)) continue;
    if (user.role === "admin") {
      if (r.status !== o.status && !TRANSITIONS.admin.includes(o.status + ">" + r.status)) return "forbidden";
      if (r.owner !== o.owner || r.created !== o.created) return "forbidden";
      continue;
    }
    if (user.role === "resident") {
      if (o.owner !== user.id) return "forbidden";
      if (!sameWithout(o, r, ["disputed", "unseen"])) return "forbidden";
      continue;
    }
    if (user.role === "employee") {
      if (!user.svc || o.svc !== user.svc) return "forbidden";
      if (r.svc !== o.svc || r.owner !== o.owner || r.created !== o.created) return "forbidden";
      if (r.status !== o.status && !TRANSITIONS.employee.includes(o.status + ">" + r.status)) return "forbidden";
      continue;
    }
    return "forbidden";
  }
  return null;
}

// src/handlers.ts
var COOKIE = "cf_session";
var MAX_AGE = 12 * 3600;
var MAX_BODY = 6e5;
function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra }
  });
}
function sameOrigin(req) {
  const o = req.headers.get("origin");
  if (!o) return true;
  try {
    return new URL(o).host === new URL(req.url).host;
  } catch {
    return false;
  }
}
async function readJson(req) {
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
async function currentUser(req, store2, now) {
  const token = readCookie(req.headers.get("cookie"), COOKIE);
  if (!token || token.length < 32 || token.length > 128) return null;
  const sess = await store2.getSession(await sha256Hex(token));
  if (!sess || sess.expires < now) return null;
  return store2.getUserById(sess.user_id);
}
async function ensureDemoUser(store2, login) {
  const existing = await store2.getUserByLogin(login);
  if (existing) return existing;
  const d = DEMO_USERS.find((u) => u.login === login);
  if (!d) return null;
  const salt = randomHex(16);
  const row = { id: d.id, login: d.login, name: d.name, role: d.role, svc: d.svc, salt, hash: await hashPassword(d.pass, salt) };
  await store2.insertUser(row);
  return await store2.getUserByLogin(login) ?? row;
}
var DUMMY_SALT = "00112233445566778899aabbccddeeff";
async function handleLogin(req, store2, now) {
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const body = await readJson(req);
  const login = String(body?.login ?? "").trim().toLowerCase().slice(0, 40);
  const password = String(body?.password ?? "").slice(0, 100);
  if (!login || !password) return json({ ok: false, code: "missing" }, 400);
  const att = await store2.getAttempts(login);
  if (att && att.until > now) return json({ ok: false, code: "locked", retryAfter: Math.ceil((att.until - now) / 1e3) }, 429);
  const user = await ensureDemoUser(store2, login);
  const computed = await hashPassword(password, user ? user.salt : DUMMY_SALT);
  const ok = !!user && safeEqual(computed, user.hash);
  if (!ok) {
    const n = (att?.n ?? 0) + 1;
    await store2.setAttempts(login, n >= 5 ? 0 : n, n >= 5 ? now + 6e4 : 0);
    if (n >= 5) await store2.addAudit(user?.id ?? null, "login_locked", login, now);
    return json({ ok: false, code: "bad_credentials" }, 401);
  }
  await store2.clearAttempts(login);
  await store2.addAudit(user.id, "login", user.role, now);
  const token = randomHex(32);
  await store2.createSession(await sha256Hex(token), user.id, now + MAX_AGE * 1e3);
  return json({ ok: true, role: user.role, name: user.name }, 200, {
    "set-cookie": `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE}`
  });
}
async function handleLogout(req, store2) {
  if (!sameOrigin(req)) return json({ ok: false }, 403);
  const token = readCookie(req.headers.get("cookie"), COOKIE);
  if (token) await store2.deleteSession(await sha256Hex(token));
  return json({ ok: true }, 200, { "set-cookie": `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
}
async function handleMe(req, store2, now) {
  const u = await currentUser(req, store2, now);
  if (!u) return json({ ok: false }, 401);
  return json({ ok: true, role: u.role, name: u.name });
}
async function loadState(store2, seed, now) {
  let st = await store2.getState();
  if (!st) {
    await store2.initState(JSON.stringify(shiftSeed(seed, now)));
    st = await store2.getState();
  }
  return { rev: st.rev, data: JSON.parse(st.data) };
}
async function handleStateGet(req, store2, seed, now) {
  const u = await currentUser(req, store2, now);
  if (!u) return json({ ok: false }, 401);
  const st = await loadState(store2, seed, now);
  const since = new URL(req.url).searchParams.get("since");
  if (since !== null && Number(since) === st.rev) return json({ ok: true, rev: st.rev, data: null });
  return json({ ok: true, rev: st.rev, data: st.data });
}
async function handleStatePost(req, store2, seed, now) {
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const u = await currentUser(req, store2, now);
  if (!u) return json({ ok: false }, 401);
  const body = await readJson(req);
  if (!body || typeof body.baseRev !== "number") return json({ ok: false, code: "bad_request" }, 400);
  const st = await loadState(store2, seed, now);
  if (body.baseRev !== st.rev) return json({ ok: false, code: "conflict", rev: st.rev, data: st.data }, 409);
  const why = authorize({ id: u.id, role: u.role, svc: u.svc }, st.data, body.data);
  if (why) return json({ ok: false, code: why }, why === "bad_shape" ? 400 : 403);
  const known = new Set(st.data.reqs.map((r) => r.id));
  for (const r of body.data.reqs) {
    if (known.has(r.id)) continue;
    if (r.photoId === void 0) {
      r.photo = false;
      continue;
    }
    const att = typeof r.photoId === "string" && /^[0-9a-f]{32}$/.test(r.photoId) ? await store2.getAttachment(r.photoId) : null;
    if (!att || att.owner_id !== u.id) return json({ ok: false, code: "forbidden" }, 403);
    r.photo = true;
  }
  const keep = {};
  for (const k of ["reqs", "nextId", "createdN", "createdByCat", "resolvedN"]) keep[k] = body.data[k];
  const okw = await store2.casState(st.rev, JSON.stringify(keep));
  if (okw) {
    const prev = new Map(st.data.reqs.map((r) => [r.id, r.status]));
    for (const r of keep.reqs) {
      if (!prev.has(r.id)) await store2.addAudit(u.id, "request_created", "\u2116" + r.id, now);
      else if (prev.get(r.id) !== r.status) await store2.addAudit(u.id, "status", `\u2116${r.id}: ${prev.get(r.id)} \u2192 ${r.status}`, now);
    }
  }
  if (!okw) {
    const again = await loadState(store2, seed, now);
    return json({ ok: false, code: "conflict", rev: again.rev, data: again.data }, 409);
  }
  return json({ ok: true, rev: st.rev + 1 });
}
async function handleReset(req, store2, seed, now) {
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const u = await currentUser(req, store2, now);
  if (!u) return json({ ok: false }, 401);
  if (u.role !== "admin") return json({ ok: false, code: "forbidden" }, 403);
  const data = shiftSeed(seed, now);
  if (validateShape(data)) return json({ ok: false }, 500);
  const rev = await store2.forceState(JSON.stringify(data));
  await store2.addAudit(u.id, "reset", "demo data", now);
  return json({ ok: true, rev, data });
}
async function handleApp(req, store2, now, html) {
  const u = await currentUser(req, store2, now);
  if (!u) return new Response(null, { status: 302, headers: { location: "/", "cache-control": "no-store" } });
  const session = JSON.stringify({ uid: u.id, role: u.role, svc: u.svc, name: u.name, login: u.login }).replace(/</g, "\\u003c");
  return new Response(html.replace("__SESSION__", () => session), {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }
  });
}
async function handleRegister(req, store2, now) {
  if (req.method !== "POST") return json({ ok: false }, 405);
  if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  const ip = req.headers.get("x-cf-ip") || "unknown";
  const key = "reg:" + ip;
  const att = await store2.getAttempts(key);
  if (att && att.until > now && att.n >= 10) return json({ ok: false, code: "rate_limited" }, 429);
  const body = await readJson(req);
  if (!body) return json({ ok: false, code: "bad_request" }, 400);
  const login = String(body.login ?? "").trim().toLowerCase();
  const name = String(body.name ?? "").trim().replace(/\s+/g, " ");
  const password = String(body.password ?? "");
  const fields = {};
  if (!/^[a-z0-9_]{3,24}$/.test(login)) fields.login = "3\u201324 \u0442\u0430\u04A3\u0431\u0430: \u043B\u0430\u0442\u044B\u043D \u04D9\u0440\u0456\u043F\u0442\u0435\u0440\u0456, \u0441\u0430\u043D\u0434\u0430\u0440 \u043D\u0435\u043C\u0435\u0441\u0435 _";
  if (name.length < 2 || name.length > 40) fields.name = "\u0410\u0442\u044B\u04A3\u044B\u0437\u0434\u044B 2\u201340 \u0442\u0430\u04A3\u0431\u0430\u043C\u0435\u043D \u0436\u0430\u0437\u044B\u04A3\u044B\u0437";
  if (password.length < 8 || password.length > 64 || !/[A-Za-zА-Яа-яӘәҒғҚқҢңӨөҰұҮүІіҺһ]/.test(password) || !/[0-9]/.test(password))
    fields.password = "\u041A\u0435\u043C\u0456\u043D\u0434\u0435 8 \u0442\u0430\u04A3\u0431\u0430, \u04D9\u0440\u0456\u043F \u043F\u0435\u043D \u0441\u0430\u043D \u0431\u043E\u043B\u0443\u044B \u043A\u0435\u0440\u0435\u043A";
  if (Object.keys(fields).length) return json({ ok: false, code: "validation", fields }, 400);
  if (DEMO_USERS.some((d) => d.login === login) || await store2.getUserByLogin(login)) return json({ ok: false, code: "taken", fields: { login: "\u0411\u04B1\u043B \u043B\u043E\u0433\u0438\u043D \u0431\u043E\u0441 \u0435\u043C\u0435\u0441" } }, 409);
  const stillOpen = att && att.until > now;
  await store2.setAttempts(key, stillOpen ? att.n + 1 : 1, stillOpen ? att.until : now + 36e5);
  const salt = randomHex(16);
  const id = "r" + randomHex(6);
  await store2.insertUser({ id, login, name, role: "resident", svc: null, salt, hash: await hashPassword(password, salt) });
  await store2.addAudit(id, "register", login, now);
  return json({ ok: true }, 201);
}
var ROLES = ["resident", "employee", "admin"];
var SVC_IDS = ["light", "road", "green", "emerg", "water"];
async function handleUsers(req, store2, now) {
  const u = await currentUser(req, store2, now);
  if (!u) return json({ ok: false, code: "unauthorized" }, 401);
  if (u.role !== "admin") return json({ ok: false, code: "forbidden" }, 403);
  const url = new URL(req.url);
  if (url.pathname === "/api/audit") {
    const rows = await store2.listAudit(40);
    const users = new Map((await store2.listUsers()).map((x) => [x.id, x.name]));
    return json({ ok: true, items: rows.map((r) => ({ t: r.t, user: r.user_id ? users.get(r.user_id) ?? r.user_id : "", action: r.action, detail: r.detail })) });
  }
  if (req.method === "GET") {
    for (const d of DEMO_USERS) await ensureDemoUser(store2, d.login);
    const rows = await store2.listUsers();
    return json({ ok: true, items: rows.map((x) => ({ id: x.id, login: x.login, name: x.name, role: x.role, svc: x.svc, me: x.id === u.id })) });
  }
  const m = url.pathname.match(/^\/api\/users\/([A-Za-z0-9-]+)$/);
  if (m && req.method === "PATCH") {
    if (!sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
    const body = await readJson(req);
    const role = String(body?.role ?? "");
    const svc = body?.svc ? String(body.svc) : null;
    if (!ROLES.includes(role) || role === "employee" && (!svc || !SVC_IDS.includes(svc))) return json({ ok: false, code: "validation" }, 400);
    if (m[1] === u.id) return json({ ok: false, code: "self" }, 409);
    const target = await store2.getUserById(m[1]);
    if (!target) return json({ ok: false, code: "not_found" }, 404);
    await store2.updateUser(target.id, role, role === "employee" ? svc : null);
    await store2.addAudit(u.id, "role_change", `${target.login}: ${target.role} \u2192 ${role}${role === "employee" ? " (" + svc + ")" : ""}`, now);
    return json({ ok: true });
  }
  return json({ ok: false, code: "not_found" }, 404);
}

// src/rest.ts
var CATS = {
  light: { svc: "light", urgent: false },
  road: { svc: "road", urgent: false },
  trash: { svc: "green", urgent: false },
  water: { svc: "water", urgent: false },
  hole: { svc: "emerg", urgent: true },
  other: { svc: null, urgent: false }
};
var ALIAS = { lighting: "light", pothole: "road", garbage: "trash", manhole: "hole" };
var DISTS = /* @__PURE__ */ new Set(["alatau", "almaly", "auezov", "bostandyk", "medeu", "nauryzbay", "turksib", "zhetysu"]);
var SVCS = /* @__PURE__ */ new Set(["light", "road", "green", "emerg", "water"]);
var RULES = [
  { from: "NEW", to: "REVIEW", who: "admin" },
  { from: "REVIEW", to: "ACCEPTED", who: "admin" },
  { from: "REVIEW", to: "REJECTED", who: "admin" },
  { from: "ACCEPTED", to: "IN_PROGRESS", who: "employee" },
  { from: "IN_PROGRESS", to: "DONE", who: "employee" }
];
var MAX_PHOTO = 5 * 1024 * 1024;
function canSee(u, r) {
  if (u.role === "admin") return true;
  if (u.role === "resident") return r.owner === u.id;
  if (u.role === "employee") return !!u.svc && r.svc === u.svc;
  return false;
}
function view(r) {
  return {
    id: r.id,
    category: r.cat,
    address: r.addr,
    description: r.desc,
    status: r.status,
    service: r.svc,
    urgent: !!r.urgent,
    created: r.created,
    updated: r.updated,
    result: r.result || "",
    reason: r.reason || "",
    district: r.dist ?? null,
    photoId: r.photoId ?? null,
    history: r.hist
  };
}
async function mutate(store2, seed, now, fn) {
  for (let i = 0; i < 4; i++) {
    const st = await loadState(store2, seed, now);
    const d = JSON.parse(JSON.stringify(st.data));
    const early = fn(d);
    if (early) return early;
    if (validateShape(d)) return json({ ok: false, code: "bad_shape" }, 500);
    const keep = {};
    for (const k of ["reqs", "nextId", "createdN", "createdByCat", "resolvedN"]) keep[k] = d[k];
    if (await store2.casState(st.rev, JSON.stringify(keep))) return null;
  }
  return json({ ok: false, code: "conflict" }, 409);
}
function sniff(b) {
  if (b.length > 12 && b[0] === 255 && b[1] === 216 && b[2] === 255) return "image/jpeg";
  if (b.length > 12 && b[0] === 137 && b[1] === 80 && b[2] === 78 && b[3] === 71 && b[4] === 13 && b[5] === 10 && b[6] === 26 && b[7] === 10) return "image/png";
  if (b.length > 12 && String.fromCharCode(...b.slice(0, 4)) === "RIFF" && String.fromCharCode(...b.slice(8, 12)) === "WEBP") return "image/webp";
  return null;
}
async function handleRest(req, store2, seed, now) {
  const url = new URL(req.url);
  const p = url.pathname;
  const m = req.method;
  const isRest = p === "/api/requests" || p.startsWith("/api/requests/") || p === "/api/analytics" || p === "/api/photos" || p.startsWith("/api/photos/");
  if (!isRest) return null;
  const u = await currentUser(req, store2, now);
  if (!u) return json({ ok: false, code: "unauthorized" }, 401);
  if (m !== "GET" && !sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);
  if (p === "/api/photos" && m === "POST") {
    if (u.role === "employee") return json({ ok: false, code: "forbidden" }, 403);
    const buf = new Uint8Array(await req.arrayBuffer());
    if (buf.length === 0) return json({ ok: false, code: "empty" }, 400);
    if (buf.length > MAX_PHOTO) return json({ ok: false, code: "too_large" }, 413);
    const mime = sniff(buf);
    if (!mime) return json({ ok: false, code: "bad_type" }, 415);
    if (await store2.countAttachments(u.id) >= 50) return json({ ok: false, code: "limit" }, 429);
    const id = randomHex(16);
    await store2.insertAttachment({ id, owner_id: u.id, mime, size: buf.length }, buf);
    return json({ ok: true, id }, 201);
  }
  if (p.startsWith("/api/photos/") && m === "GET") {
    const id = p.slice("/api/photos/".length);
    if (!/^[0-9a-f]{32}$/.test(id)) return json({ ok: false, code: "not_found" }, 404);
    const att = await store2.getAttachment(id);
    if (!att) return json({ ok: false, code: "not_found" }, 404);
    let allowed = u.role === "admin" || att.owner_id === u.id;
    if (!allowed) {
      const st = await loadState(store2, seed, now);
      const r = st.data.reqs.find((x) => x.photoId === id);
      allowed = !!r && canSee(u, r);
    }
    if (!allowed) return json({ ok: false, code: "forbidden" }, 403);
    const bytes = await store2.readAttachment(id);
    if (!bytes) return json({ ok: false, code: "not_found" }, 404);
    return new Response(bytes, {
      headers: {
        "content-type": att.mime,
        "content-length": String(bytes.length),
        "cache-control": "private, max-age=3600",
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'none'; sandbox"
      }
    });
  }
  if (p === "/api/analytics" && m === "GET") {
    if (u.role === "resident") return json({ ok: false, code: "forbidden" }, 403);
    const st = await loadState(store2, seed, now);
    const list = st.data.reqs.filter((r) => canSee(u, r));
    const byStatus = {};
    const byCategory = {};
    const byDistrict = {};
    for (const r of list) {
      byStatus[r.status] = (byStatus[r.status] || 0) + 1;
      byCategory[r.cat] = (byCategory[r.cat] || 0) + 1;
      if (r.dist) byDistrict[r.dist] = (byDistrict[r.dist] || 0) + 1;
    }
    const total = list.length;
    const done = byStatus.DONE || 0;
    return json({ ok: true, scope: u.role === "admin" ? "all" : u.svc, total, byStatus, byCategory, byDistrict, resolvedPercent: total ? Math.round(done / total * 100) : 0 });
  }
  if (p === "/api/requests" && m === "GET") {
    const st = await loadState(store2, seed, now);
    const status = url.searchParams.get("status");
    const list = st.data.reqs.filter((r) => canSee(u, r) && (!status || r.status === status));
    list.sort((a, b) => b.id - a.id);
    return json({ ok: true, items: list.map(view) });
  }
  if (p === "/api/requests" && m === "POST") {
    if (u.role === "employee") return json({ ok: false, code: "forbidden" }, 403);
    const body = await readJson(req);
    if (!body) return json({ ok: false, code: "bad_request" }, 400);
    const raw = String(body.category ?? "").trim();
    const cat = ALIAS[raw] ?? raw;
    const addr = String(body.address ?? "").trim();
    const desc = String(body.description ?? "").trim();
    const fields = [];
    if (!CATS[cat]) fields.push("category");
    if (addr.length < 1 || addr.length > 200) fields.push("address");
    if (desc.length < 3 || desc.length > 300) fields.push("description");
    const dist = body.district === void 0 || body.district === null || body.district === "" ? null : String(body.district);
    if (dist !== null && !DISTS.has(dist)) fields.push("district");
    if (fields.length) return json({ ok: false, code: "validation", fields }, 400);
    let photoId = null;
    if (body.photoId !== void 0 && body.photoId !== null) {
      const att = typeof body.photoId === "string" && /^[0-9a-f]{32}$/.test(body.photoId) ? await store2.getAttachment(body.photoId) : null;
      if (!att || att.owner_id !== u.id) return json({ ok: false, code: "bad_photo" }, 400);
      photoId = body.photoId;
    }
    let newId = 0;
    const err = await mutate(store2, seed, now, (d) => {
      newId = d.nextId++;
      const rec = {
        id: newId,
        cat,
        addr,
        desc,
        owner: u.id,
        status: "NEW",
        svc: null,
        urgent: CATS[cat].urgent,
        created: now,
        updated: now,
        hist: [{ t: now, from: null, to: "NEW", by: u.role === "admin" ? "\u04D8\u043A\u0456\u043C\u0448\u0456" : "\u0422\u04B1\u0440\u0493\u044B\u043D" }],
        result: "",
        reason: "",
        notes: [],
        disputed: false,
        handled: false,
        unseen: false,
        photo: !!photoId
      };
      if (photoId) rec.photoId = photoId;
      if (dist) rec.dist = dist;
      d.reqs.push(rec);
      d.createdN++;
      d.createdByCat[cat] = (d.createdByCat[cat] || 0) + 1;
      return null;
    });
    if (err) return err;
    return json({ ok: true, id: newId }, 201, { location: "/api/requests/" + newId });
  }
  const one = p.match(/^\/api\/requests\/(\d+)$/);
  if (one && m === "GET") {
    const st = await loadState(store2, seed, now);
    const r = st.data.reqs.find((x) => x.id === Number(one[1]));
    if (!r) return json({ ok: false, code: "not_found" }, 404);
    if (!canSee(u, r)) return json({ ok: false, code: "forbidden" }, 403);
    return json({ ok: true, item: view(r) });
  }
  const stat = p.match(/^\/api\/requests\/(\d+)\/status$/);
  if (stat && m === "PATCH") {
    const id = Number(stat[1]);
    const body = await readJson(req);
    if (!body) return json({ ok: false, code: "bad_request" }, 400);
    const to = String(body.status ?? "");
    const expected = body.expectedUpdated;
    const err = await mutate(store2, seed, now, (d) => {
      const r = d.reqs.find((x) => x.id === id);
      if (!r) return json({ ok: false, code: "not_found" }, 404);
      if (!canSee(u, r)) return json({ ok: false, code: "forbidden" }, 403);
      if (typeof expected === "number" && expected !== r.updated) return json({ ok: false, code: "conflict", item: view(r) }, 409);
      const rule = RULES.find((x) => x.from === r.status && x.to === to);
      if (!rule) return json({ ok: false, code: "conflict", item: view(r) }, 409);
      if (rule.who !== u.role) return json({ ok: false, code: "forbidden" }, 403);
      if (to === "ACCEPTED" && !SVCS.has(String(body.svc))) return json({ ok: false, code: "validation", fields: ["svc"] }, 400);
      if (to === "REJECTED" && !String(body.reason ?? "").trim()) return json({ ok: false, code: "validation", fields: ["reason"] }, 400);
      if (to === "DONE" && !String(body.result ?? "").trim()) return json({ ok: false, code: "validation", fields: ["result"] }, 400);
      r.hist.push({ t: now, from: r.status, to, by: u.role === "admin" ? "\u04D8\u043A\u0456\u043C\u0448\u0456" : u.name });
      r.status = to;
      r.updated = now;
      if (to === "ACCEPTED") r.svc = String(body.svc);
      if (to === "REJECTED") r.reason = String(body.reason).trim().slice(0, 300);
      if (to === "DONE") {
        r.result = String(body.result).trim().slice(0, 300);
        d.resolvedN++;
      }
      r.unseen = true;
      return null;
    });
    if (err) return err;
    return json({ ok: true });
  }
  return json({ ok: false, code: "not_found" }, 404);
}

// src/seed.json
var seed_default = { reqs: [{ id: 1046, cat: "light", addr: "\u0420\u043E\u0437\u044B\u0431\u0430\u043A\u0438\u0435\u0432 \u043A\u04E9\u0448\u0435\u0441\u0456, 150", desc: "\u0415\u043A\u0456 \u0448\u0430\u043C \u0431\u0456\u0440 \u0430\u0439\u043C\u0430\u049B\u0442\u0430 \u0436\u0430\u043D\u0431\u0430\u0439\u0434\u044B.", owner: "u14", status: "ACCEPTED", svc: "light", urgent: false, created: -108e6, updated: -378e5, hist: [{ t: -108e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -729e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -378e5, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "bostandyk" }, { id: 1045, cat: "light", addr: "\u0422\u04E9\u043B\u0435 \u0431\u0438 \u043A\u04E9\u0448\u0435\u0441\u0456, 112", desc: "\u04AE\u0448 \u0448\u0430\u043C \u049B\u0430\u0442\u0430\u0440\u044B\u043D\u0430\u043D \u0441\u04E9\u043D\u0456\u043F \u049B\u0430\u043B\u0493\u0430\u043D, \u0442\u04AF\u043D\u0434\u0435 \u049B\u0430\u0440\u0430\u04A3\u0493\u044B.", owner: "u2", status: "NEW", svc: null, urgent: false, created: -72e5, updated: -252e4, hist: [{ t: -72e5, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "almaly" }, { id: 1044, cat: "hole", addr: "\u0410\u0431\u0430\u0439 \u0434\u0430\u04A3\u0493\u044B\u043B\u044B, 31, \u043F\u043E\u0434\u044A\u0435\u0437\u0434 \u0430\u043B\u0434\u044B", desc: "\u049A\u04B1\u0434\u044B\u049B \u049B\u0430\u049B\u043F\u0430\u0493\u044B \u0436\u043E\u049B, \u0436\u0430\u043D\u044B\u043D\u0434\u0430 \u0431\u0430\u043B\u0430\u043B\u0430\u0440 \u043E\u0439\u043D\u0430\u0439\u0434\u044B.", owner: "u3", status: "NEW", svc: null, urgent: true, created: -18e6, updated: -63e5, hist: [{ t: -18e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: true, dist: "almaly" }, { id: 1042, cat: "light", addr: "\u0410\u0431\u0430\u0439 \u0434\u0430\u04A3\u0493\u044B\u043B\u044B, 25", desc: "\u041A\u04E9\u0448\u0435 \u0448\u0430\u043C\u044B \u0456\u0441\u0442\u0435\u043C\u0435\u0439 \u0442\u04B1\u0440.", owner: "u1", status: "ACCEPTED", svc: "light", urgent: false, created: -72e6, updated: -216e5, hist: [{ t: -72e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -468e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -216e5, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [{ t: -144e5, by: "\u0422\u04AF\u043D\u0433\u0456 \u0430\u0443\u044B\u0441\u044B\u043C", text: "\u0422\u0456\u0440\u0435\u043A\u0442\u0456\u04A3 \u0442\u04AF\u0431\u0456 \u0448\u0456\u0440\u0456\u0433\u0435\u043D\u0434\u0435\u0439 \u0431\u043E\u043B\u044B\u043F \u043A\u04E9\u0440\u0456\u043D\u0435\u0434\u0456, \u0441\u0430\u0442\u044B\u043C\u0435\u043D \u0431\u0430\u0440\u0493\u0430\u043D \u0436\u04E9\u043D." }], disputed: false, handled: false, unseen: false, photo: false, dist: "almaly" }, { id: 1041, cat: "road", addr: "\u0421\u04D9\u0442\u0431\u0430\u0435\u0432 \u043A\u04E9\u0448\u0435\u0441\u0456, 90", desc: "\u0416\u043E\u043B\u0434\u0430 \u0442\u0435\u0440\u0435\u04A3 \u0448\u04B1\u04A3\u049B\u044B\u0440 \u0431\u0430\u0440.", owner: "u4", status: "IN_PROGRESS", svc: "road", urgent: false, created: -252e6, updated: -288e5, hist: [{ t: -252e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -1776e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -1032e5, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -288e5, from: "ACCEPTED", to: "IN_PROGRESS", by: "\u0415\u0440\u043C\u0435\u043A" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "auezov" }, { id: 1040, cat: "trash", addr: "\u0420\u0430\u0439\u044B\u043C\u0431\u0435\u043A \u0434\u0430\u04A3\u0493\u044B\u043B\u044B, 214, \u0430\u044F\u043B\u0434\u0430\u043C\u0430", desc: "\u049A\u043E\u049B\u044B\u0441 \u0436\u04D9\u0448\u0456\u0433\u0456 \u0442\u043E\u043B\u044B\u043F, \u0430\u0439\u043D\u0430\u043B\u0430\u0441\u044B\u043D\u0430 \u0448\u0430\u0448\u044B\u043B\u044B\u043F \u0436\u0430\u0442\u044B\u0440.", owner: "u1", status: "REVIEW", svc: null, urgent: false, created: -324e5, updated: -108e5, hist: [{ t: -324e5, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -108e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "turksib" }, { id: 1039, cat: "water", addr: "\u0422\u04E9\u043B\u0435 \u0431\u0438 \u043A\u04E9\u0448\u0435\u0441\u0456, 59", desc: "\u049A\u0430\u0431\u044B\u0440\u0493\u0430\u0434\u0430\u043D \u0441\u0443 \u0430\u0493\u044B\u043F \u0442\u04B1\u0440.", owner: "u5", status: "ACCEPTED", svc: "water", urgent: false, created: -936e5, updated: -36e6, hist: [{ t: -936e5, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -648e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -36e6, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "almaly" }, { id: 1038, cat: "trash", addr: "\u0416\u0430\u043D\u0434\u043E\u0441\u043E\u0432 \u043A\u04E9\u0448\u0435\u0441\u0456, 8", desc: "\u041A\u043E\u043D\u0442\u0435\u0439\u043D\u0435\u0440 \u0442\u043E\u043B\u044B\u043F \u043A\u0435\u0442\u0442\u0456.", owner: "u1", status: "DONE", svc: "green", urgent: false, created: -3456e5, updated: -72e6, hist: [{ t: -3456e5, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -2772e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -2088e5, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -1404e5, from: "ACCEPTED", to: "IN_PROGRESS", by: "\u0421\u0435\u0440\u0456\u043A" }, { t: -72e6, from: "IN_PROGRESS", to: "DONE", by: "\u0421\u0435\u0440\u0456\u043A" }], result: "\u041A\u043E\u043D\u0442\u0435\u0439\u043D\u0435\u0440 \u0431\u043E\u0441\u0430\u0442\u044B\u043B\u0434\u044B, \u0430\u0439\u043D\u0430\u043B\u0430\u0441\u044B \u0442\u0430\u0437\u0430\u043B\u0430\u043D\u0434\u044B.", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "zhetysu" }, { id: 1037, cat: "road", addr: "\u041D\u0430\u0437\u0430\u0440\u0431\u0430\u0435\u0432 \u0434\u0430\u04A3\u0493\u044B\u043B\u044B, 100", desc: "\u0410\u0441\u0444\u0430\u043B\u044C\u0442 \u0436\u0430\u0440\u044B\u043B\u0493\u0430\u043D.", owner: "u6", status: "REJECTED", svc: null, urgent: false, created: -396e6, updated: -216e6, hist: [{ t: -396e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -306e6, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -216e6, from: "REVIEW", to: "REJECTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "\u0411\u04B1\u043B \u043C\u0435\u043A\u0435\u043D\u0436\u0430\u0439 \u0431\u043E\u0439\u044B\u043D\u0448\u0430 1031-\u04E9\u0442\u0456\u043D\u0456\u0448 \u0431\u04B1\u0440\u044B\u043D \u0442\u0456\u0440\u043A\u0435\u043B\u0433\u0435\u043D, \u049B\u0430\u0439\u0442\u0430\u043B\u0430\u043D\u0493\u0430\u043D \u04E9\u0442\u0456\u043D\u0456\u0448.", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "medeu" }, { id: 1036, cat: "light", addr: "\u0421\u0435\u0439\u0444\u0443\u043B\u043B\u0438\u043D \u0434\u0430\u04A3\u0493\u044B\u043B\u044B, 300", desc: "\u0410\u044F\u043B\u0434\u0430\u043C\u0430\u0434\u0430\u0493\u044B \u0448\u0430\u043C \u0436\u0430\u043D\u0431\u0430\u0439\u0434\u044B.", owner: "u7", status: "DONE", svc: "light", urgent: false, created: -432e6, updated: -18e7, hist: [{ t: -432e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -369e6, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -306e6, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -243e6, from: "ACCEPTED", to: "IN_PROGRESS", by: "\u0413\u04AF\u043B\u043D\u04D9\u0440" }, { t: -18e7, from: "IN_PROGRESS", to: "DONE", by: "\u0413\u04AF\u043B\u043D\u04D9\u0440" }], result: "\u0428\u0430\u043C \u0430\u0443\u044B\u0441\u0442\u044B\u0440\u044B\u043B\u0434\u044B, \u0436\u0430\u0440\u044B\u049B \u0436\u0430\u043D\u044B\u043F \u0442\u04B1\u0440.", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "auezov" }, { id: 1035, cat: "light", addr: "\u0422\u04E9\u043B\u0435 \u0431\u0438 \u043A\u04E9\u0448\u0435\u0441\u0456, 130", desc: "\u0428\u0430\u043C \u0436\u044B\u043F\u044B\u043B\u044B\u049B\u0442\u0430\u0439\u0434\u044B.", owner: "u8", status: "IN_PROGRESS", svc: "light", urgent: false, created: -144e6, updated: -18e6, hist: [{ t: -144e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -102e6, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -6e7, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -18e6, from: "ACCEPTED", to: "IN_PROGRESS", by: "\u0413\u04AF\u043B\u043D\u04D9\u0440" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "bostandyk" }, { id: 1034, cat: "light", addr: "\u0416\u0456\u0431\u0435\u043A \u0436\u043E\u043B\u044B, 40", desc: "\u04AE\u0448 \u0448\u0430\u043C\u043D\u044B\u04A3 \u0431\u0456\u0440\u0435\u0443\u0456 \u0436\u0430\u043D\u0431\u0430\u0439\u0434\u044B.", owner: "u9", status: "ACCEPTED", svc: "light", urgent: false, created: -18e7, updated: -648e5, hist: [{ t: -18e7, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -1224e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -648e5, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "almaly" }, { id: 1033, cat: "hole", addr: "\u049A\u0430\u0431\u0430\u043D\u0431\u0430\u0439 \u0431\u0430\u0442\u044B\u0440 \u043A\u04E9\u0448\u0435\u0441\u0456, 77", desc: "\u04AE\u0437\u0456\u043B\u0433\u0435\u043D \u0441\u044B\u043C \u0436\u0435\u0440\u0434\u0435 \u0436\u0430\u0442\u044B\u0440.", owner: "u10", status: "ACCEPTED", svc: "emerg", urgent: true, created: -108e5, updated: -36e5, hist: [{ t: -108e5, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -72e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -36e5, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: true, dist: "medeu" }, { id: 1032, cat: "trash", addr: "\u0413\u043E\u0433\u043E\u043B\u044C \u043A\u04E9\u0448\u0435\u0441\u0456, 20", desc: "\u049A\u043E\u049B\u044B\u0441 \u0431\u0456\u0440\u043D\u0435\u0448\u0435 \u043A\u04AF\u043D \u0448\u044B\u0493\u0430\u0440\u044B\u043B\u043C\u0430\u0493\u0430\u043D.", owner: "u11", status: "DONE", svc: "green", urgent: false, created: -504e6, updated: -324e6, hist: [{ t: -504e6, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -459e6, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -414e6, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -369e6, from: "ACCEPTED", to: "IN_PROGRESS", by: "\u0421\u0435\u0440\u0456\u043A" }, { t: -324e6, from: "IN_PROGRESS", to: "DONE", by: "\u0421\u0435\u0440\u0456\u043A" }], result: "\u049A\u043E\u049B\u044B\u0441 \u0448\u044B\u0493\u0430\u0440\u044B\u043B\u0434\u044B.", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "zhetysu" }, { id: 1031, cat: "road", addr: "\u041D\u0430\u0437\u0430\u0440\u0431\u0430\u0435\u0432 \u0434\u0430\u04A3\u0493\u044B\u043B\u044B, 98", desc: "\u0416\u043E\u043B \u0448\u0435\u0442\u0456\u043D\u0434\u0435 \u0448\u04B1\u04A3\u049B\u044B\u0440.", owner: "u12", status: "DONE", svc: "road", urgent: false, created: -54e7, updated: -252e6, hist: [{ t: -54e7, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -468e6, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -396e6, from: "REVIEW", to: "ACCEPTED", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }, { t: -324e6, from: "ACCEPTED", to: "IN_PROGRESS", by: "\u0415\u0440\u043C\u0435\u043A" }, { t: -252e6, from: "IN_PROGRESS", to: "DONE", by: "\u0415\u0440\u043C\u0435\u043A" }], result: "\u0428\u04B1\u04A3\u049B\u044B\u0440 \u0436\u0430\u0431\u044B\u043B\u0434\u044B.", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "medeu" }, { id: 1030, cat: "other", addr: "\u041C\u04D9\u043B\u0456\u043A \u0492\u0430\u0431\u0434\u0443\u043B\u043B\u0438\u043D \u043A\u04E9\u0448\u0435\u0441\u0456, 5", desc: "\u041E\u0439\u044B\u043D \u0430\u043B\u0430\u04A3\u044B\u043D\u0434\u0430\u0493\u044B \u043E\u0440\u044B\u043D\u0434\u044B\u049B \u0441\u044B\u043D\u0493\u0430\u043D.", owner: "u13", status: "REVIEW", svc: null, urgent: false, created: -432e5, updated: -252e5, hist: [{ t: -432e5, from: null, to: "NEW", by: "\u0422\u04B1\u0440\u0493\u044B\u043D" }, { t: -252e5, from: "NEW", to: "REVIEW", by: "\u04D8\u043A\u0456\u043C\u0448\u0456" }], result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: false, dist: "alatau" }], nextId: 1047, createdN: 0, createdByCat: {}, resolvedN: 0 };

// src/server.ts
var PORT = Number(process.env.PORT || 3e3);
var DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), "data");
var PUBLIC = process.env.PUBLIC_DIR || path.join(process.cwd(), "public");
fs.mkdirSync(DATA_DIR, { recursive: true });
var FILES = path.join(DATA_DIR, "files");
fs.mkdirSync(FILES, { recursive: true });
var db = new DatabaseSync(path.join(DATA_DIR, "cityflow.db"));
db.exec(`
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL, svc TEXT, salt TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (login TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attachments (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, user_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK (id = 1), rev INTEGER NOT NULL, data TEXT NOT NULL);
`);
var q = (sql) => db.prepare(sql);
var store = {
  async getUserByLogin(l) {
    return q("SELECT * FROM users WHERE login = ?").get(l) ?? null;
  },
  async getUserById(id) {
    return q("SELECT * FROM users WHERE id = ?").get(id) ?? null;
  },
  async insertUser(u) {
    q("INSERT OR IGNORE INTO users (id, login, name, role, svc, salt, hash) VALUES (?, ?, ?, ?, ?, ?, ?)").run(u.id, u.login, u.name, u.role, u.svc, u.salt, u.hash);
  },
  async createSession(h, uid, exp) {
    q("DELETE FROM sessions WHERE expires < ?").run(Date.now());
    q("INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)").run(h, uid, exp);
  },
  async getSession(h) {
    return q("SELECT user_id, expires FROM sessions WHERE token = ?").get(h) ?? null;
  },
  async deleteSession(h) {
    q("DELETE FROM sessions WHERE token = ?").run(h);
  },
  async getAttempts(l) {
    return q("SELECT n, until FROM login_attempts WHERE login = ?").get(l) ?? null;
  },
  async setAttempts(l, n, u) {
    q("INSERT INTO login_attempts (login, n, until) VALUES (?, ?, ?) ON CONFLICT(login) DO UPDATE SET n = excluded.n, until = excluded.until").run(l, n, u);
  },
  async clearAttempts(l) {
    q("DELETE FROM login_attempts WHERE login = ?").run(l);
  },
  async getState() {
    return q("SELECT rev, data FROM app_state WHERE id = 1").get() ?? null;
  },
  async initState(d) {
    q("INSERT OR IGNORE INTO app_state (id, rev, data) VALUES (1, 1, ?)").run(d);
  },
  async casState(b, d) {
    return Number(q("UPDATE app_state SET rev = ?, data = ? WHERE id = 1 AND rev = ?").run(b + 1, d, b).changes) > 0;
  },
  async insertAttachment(a, bytes) {
    fs.writeFileSync(path.join(FILES, a.id), bytes, { mode: 384 });
    q("INSERT INTO attachments (id, owner_id, mime, size, created) VALUES (?, ?, ?, ?, ?)").run(a.id, a.owner_id, a.mime, a.size, Date.now());
  },
  async getAttachment(id) {
    return q("SELECT id, owner_id, mime, size FROM attachments WHERE id = ?").get(id) ?? null;
  },
  async readAttachment(id) {
    if (!/^[0-9a-f]{32}$/.test(id)) return null;
    try {
      return new Uint8Array(fs.readFileSync(path.join(FILES, id)));
    } catch {
      return null;
    }
  },
  async countAttachments(o) {
    return Number(q("SELECT COUNT(*) AS n FROM attachments WHERE owner_id = ?").get(o).n);
  },
  async listUsers() {
    return q("SELECT * FROM users ORDER BY role, login").all();
  },
  async updateUser(id, role, svc) {
    q("UPDATE users SET role = ?, svc = ? WHERE id = ?").run(role, svc, id);
    q("DELETE FROM sessions WHERE user_id = ?").run(id);
  },
  async addAudit(uid, action, detail, now) {
    q("INSERT INTO audit (t, user_id, action, detail) VALUES (?, ?, ?, ?)").run(now, uid, action, String(detail).slice(0, 200));
  },
  async listAudit(n) {
    return q("SELECT t, user_id, action, detail FROM audit ORDER BY id DESC LIMIT ?").all(n);
  },
  async forceState(d) {
    const cur = q("SELECT rev FROM app_state WHERE id = 1").get();
    const rev = (cur?.rev ?? 0) + 1;
    q("INSERT INTO app_state (id, rev, data) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET rev = excluded.rev, data = excluded.data").run(rev, d);
    return rev;
  }
};
var appHtml = fs.readFileSync(path.join(PUBLIC, "app.html"), "utf8");
var loginHtml = fs.readFileSync(path.join(PUBLIC, "login.html"), "utf8");
var registerHtml = fs.readFileSync(path.join(PUBLIC, "register.html"), "utf8");
var SECURE = process.env.COOKIE_SECURE !== "false";
var SEC = {
  "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "same-origin",
  "strict-transport-security": "max-age=15552000"
};
async function route(req) {
  const p = new URL(req.url).pathname, now = Date.now();
  if (p === "/healthz") return new Response("ok");
  const rest = await handleRest(req, store, seed_default, now);
  if (rest) return rest;
  if (p === "/api/register") return handleRegister(req, store, now);
  if (p === "/api/users" || p.startsWith("/api/users/") || p === "/api/audit") return handleUsers(req, store, now);
  if (p === "/api/login") return handleLogin(req, store, now);
  if (p === "/api/logout") return handleLogout(req, store);
  if (p === "/api/me") return handleMe(req, store, now);
  if (p === "/api/state") return req.method === "POST" ? handleStatePost(req, store, seed_default, now) : handleStateGet(req, store, seed_default, now);
  if (p === "/api/reset") return handleReset(req, store, seed_default, now);
  if (p === "/app") return handleApp(req, store, now, appHtml);
  if (p === "/" || p === "/index.html") return new Response(loginHtml, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  if (p === "/register") return new Response(registerHtml, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  if (p === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n", { headers: { "content-type": "text/plain" } });
  return new Response("\u0411\u0435\u0442 \u0442\u0430\u0431\u044B\u043B\u043C\u0430\u0434\u044B", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
}
var server = http.createServer(async (rq, rs) => {
  try {
    const proto = rq.headers["x-forwarded-proto"] || "http";
    const url = `${proto}://${rq.headers.host || "localhost"}${rq.url}`;
    const chunks = [];
    let size = 0;
    for await (const c of rq) {
      size += c.length;
      if (size > (rq.url === "/api/photos" ? 56e5 : 7e5)) {
        rs.writeHead(413).end();
        return;
      }
      chunks.push(c);
    }
    const hasBody = !["GET", "HEAD"].includes(rq.method);
    const hdrs = { ...rq.headers };
    delete hdrs["x-cf-ip"];
    hdrs["x-cf-ip"] = process.env.TRUST_PROXY === "1" ? String(rq.headers["x-forwarded-for"] || rq.socket.remoteAddress).split(",")[0].trim() : rq.socket.remoteAddress || "unknown";
    const req = new Request(url, { method: rq.method, headers: hdrs, body: hasBody ? Buffer.concat(chunks) : void 0 });
    const res = await route(req);
    const h = {};
    res.headers.forEach((v, k) => h[k] = v);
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
