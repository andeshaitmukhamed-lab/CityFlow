// REST API по таблице 7 отчёта: /api/requests, /api/requests/{id}, /api/requests/{id}/status, /api/analytics, /api/photos.
import { json, sameOrigin, readJson, currentUser, loadState, type Store } from "./handlers.ts";
import { randomHex, validateShape, type Rec } from "./core.ts";

const CATS: Record<string, { svc: string | null; urgent: boolean }> = {
  light: { svc: "light", urgent: false },
  road: { svc: "road", urgent: false },
  trash: { svc: "green", urgent: false },
  water: { svc: "water", urgent: false },
  hole: { svc: "emerg", urgent: true },
  other: { svc: null, urgent: false },
};
const ALIAS: Record<string, string> = { lighting: "light", pothole: "road", garbage: "trash", manhole: "hole" };
const DISTS = new Set(["alatau", "almaly", "auezov", "bostandyk", "medeu", "nauryzbay", "turksib", "zhetysu"]);
const SVCS = new Set(["light", "road", "green", "emerg", "water"]);
const RULES = [
  { from: "NEW", to: "REVIEW", who: "admin" },
  { from: "REVIEW", to: "ACCEPTED", who: "admin" },
  { from: "REVIEW", to: "REJECTED", who: "admin" },
  { from: "ACCEPTED", to: "IN_PROGRESS", who: "employee" },
  { from: "IN_PROGRESS", to: "DONE", who: "employee" },
];
const MAX_PHOTO = 5 * 1024 * 1024;

type U = { id: string; role: string; name: string; svc: string | null };

function canSee(u: U, r: Rec): boolean {
  if (u.role === "admin") return true;
  if (u.role === "resident") return r.owner === u.id;
  if (u.role === "employee") return !!u.svc && r.svc === u.svc;
  return false;
}
function view(r: Rec) {
  return {
    id: r.id, category: r.cat, address: r.addr, description: r.desc, status: r.status, service: r.svc,
    urgent: !!r.urgent, created: r.created, updated: r.updated, result: r.result || "", reason: r.reason || "",
    district: r.dist ?? null, photoId: r.photoId ?? null, history: r.hist,
  };
}

/** read -> change -> compare-and-set, with retries (optimistic locking) */
async function mutate(store: Store, seed: Rec, now: number, fn: (d: Rec) => Response | null): Promise<Response | null> {
  for (let i = 0; i < 4; i++) {
    const st = await loadState(store, seed, now);
    const d = JSON.parse(JSON.stringify(st.data));
    const early = fn(d);
    if (early) return early;
    if (validateShape(d)) return json({ ok: false, code: "bad_shape" }, 500);
    const keep: Rec = {};
    for (const k of ["reqs", "nextId", "createdN", "createdByCat", "resolvedN"]) keep[k] = d[k];
    if (await store.casState(st.rev, JSON.stringify(keep))) return null;
  }
  return json({ ok: false, code: "conflict" }, 409);
}

function sniff(b: Uint8Array): string | null {
  if (b.length > 12 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b.length > 12 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a) return "image/png";
  if (b.length > 12 && String.fromCharCode(...b.slice(0, 4)) === "RIFF" && String.fromCharCode(...b.slice(8, 12)) === "WEBP") return "image/webp";
  return null;
}

export async function handleRest(req: Request, store: Store, seed: Rec, now: number): Promise<Response | null> {
  const url = new URL(req.url);
  const p = url.pathname;
  const m = req.method;
  const isRest = p === "/api/requests" || p.startsWith("/api/requests/") || p === "/api/analytics" || p === "/api/photos" || p.startsWith("/api/photos/");
  if (!isRest) return null;

  const u = (await currentUser(req, store, now)) as U | null;
  if (!u) return json({ ok: false, code: "unauthorized" }, 401);
  if (m !== "GET" && !sameOrigin(req)) return json({ ok: false, code: "origin" }, 403);

  /* ---- фото ---- */
  if (p === "/api/photos" && m === "POST") {
    if (u.role === "employee") return json({ ok: false, code: "forbidden" }, 403);
    const buf = new Uint8Array(await req.arrayBuffer());
    if (buf.length === 0) return json({ ok: false, code: "empty" }, 400);
    if (buf.length > MAX_PHOTO) return json({ ok: false, code: "too_large" }, 413);
    const mime = sniff(buf);
    if (!mime) return json({ ok: false, code: "bad_type" }, 415);
    if ((await store.countAttachments(u.id)) >= 50) return json({ ok: false, code: "limit" }, 429);
    const id = randomHex(16);
    await store.insertAttachment({ id, owner_id: u.id, mime, size: buf.length }, buf);
    return json({ ok: true, id }, 201);
  }
  if (p.startsWith("/api/photos/") && m === "GET") {
    const id = p.slice("/api/photos/".length);
    if (!/^[0-9a-f]{32}$/.test(id)) return json({ ok: false, code: "not_found" }, 404);
    const att = await store.getAttachment(id);
    if (!att) return json({ ok: false, code: "not_found" }, 404);
    let allowed = u.role === "admin" || att.owner_id === u.id;
    if (!allowed) {
      const st = await loadState(store, seed, now);
      const r = st.data.reqs.find((x: Rec) => x.photoId === id);
      allowed = !!r && canSee(u, r);
    }
    if (!allowed) return json({ ok: false, code: "forbidden" }, 403);
    const bytes = await store.readAttachment(id);
    if (!bytes) return json({ ok: false, code: "not_found" }, 404);
    return new Response(bytes as BodyInit, {
      headers: {
        "content-type": att.mime,
        "content-length": String(bytes.length),
        "cache-control": "private, max-age=3600",
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'none'; sandbox",
      },
    });
  }

  /* ---- аналитика ---- */
  if (p === "/api/analytics" && m === "GET") {
    if (u.role === "resident") return json({ ok: false, code: "forbidden" }, 403);
    const st = await loadState(store, seed, now);
    const list = st.data.reqs.filter((r: Rec) => canSee(u, r));
    const byStatus: Record<string, number> = {};
    const byCategory: Record<string, number> = {};
    const byDistrict: Record<string, number> = {};
    for (const r of list) {
      byStatus[r.status] = (byStatus[r.status] || 0) + 1;
      byCategory[r.cat] = (byCategory[r.cat] || 0) + 1;
      if (r.dist) byDistrict[r.dist] = (byDistrict[r.dist] || 0) + 1;
    }
    const total = list.length;
    const done = byStatus.DONE || 0;
    return json({ ok: true, scope: u.role === "admin" ? "all" : u.svc, total, byStatus, byCategory, byDistrict, resolvedPercent: total ? Math.round((done / total) * 100) : 0 });
  }

  /* ---- өтініштер ---- */
  if (p === "/api/requests" && m === "GET") {
    const st = await loadState(store, seed, now);
    const status = url.searchParams.get("status");
    const list = st.data.reqs.filter((r: Rec) => canSee(u, r) && (!status || r.status === status));
    list.sort((a: Rec, b: Rec) => b.id - a.id);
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
    const fields: string[] = [];
    if (!CATS[cat]) fields.push("category");
    if (addr.length < 1 || addr.length > 200) fields.push("address");
    if (desc.length < 3 || desc.length > 300) fields.push("description");
    const dist = body.district === undefined || body.district === null || body.district === "" ? null : String(body.district);
    if (dist !== null && !DISTS.has(dist)) fields.push("district");
    if (fields.length) return json({ ok: false, code: "validation", fields }, 400);
    let photoId: string | null = null;
    if (body.photoId !== undefined && body.photoId !== null) {
      const att = typeof body.photoId === "string" && /^[0-9a-f]{32}$/.test(body.photoId) ? await store.getAttachment(body.photoId) : null;
      if (!att || att.owner_id !== u.id) return json({ ok: false, code: "bad_photo" }, 400);
      photoId = body.photoId;
    }
    let newId = 0;
    const err = await mutate(store, seed, now, (d) => {
      newId = d.nextId++;
      const rec: Rec = {
        id: newId, cat, addr, desc, owner: u.id, status: "NEW", svc: null, urgent: CATS[cat].urgent, created: now, updated: now,
        hist: [{ t: now, from: null, to: "NEW", by: u.role === "admin" ? "Әкімші" : "Тұрғын" }],
        result: "", reason: "", notes: [], disputed: false, handled: false, unseen: false, photo: !!photoId,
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
    const st = await loadState(store, seed, now);
    const r = st.data.reqs.find((x: Rec) => x.id === Number(one[1]));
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
    const err = await mutate(store, seed, now, (d) => {
      const r = d.reqs.find((x: Rec) => x.id === id);
      if (!r) return json({ ok: false, code: "not_found" }, 404);
      if (!canSee(u, r)) return json({ ok: false, code: "forbidden" }, 403);
      if (typeof expected === "number" && expected !== r.updated) return json({ ok: false, code: "conflict", item: view(r) }, 409);
      const rule = RULES.find((x) => x.from === r.status && x.to === to);
      if (!rule) return json({ ok: false, code: "conflict", item: view(r) }, 409);
      if (rule.who !== u.role) return json({ ok: false, code: "forbidden" }, 403);
      if (to === "ACCEPTED" && !SVCS.has(String(body.svc))) return json({ ok: false, code: "validation", fields: ["svc"] }, 400);
      if (to === "REJECTED" && !String(body.reason ?? "").trim()) return json({ ok: false, code: "validation", fields: ["reason"] }, 400);
      if (to === "DONE" && !String(body.result ?? "").trim()) return json({ ok: false, code: "validation", fields: ["result"] }, 400);
      r.hist.push({ t: now, from: r.status, to, by: u.role === "admin" ? "Әкімші" : u.name });
      r.status = to;
      r.updated = now;
      if (to === "ACCEPTED") r.svc = String(body.svc);
      if (to === "REJECTED") r.reason = String(body.reason).trim().slice(0, 300);
      if (to === "DONE") { r.result = String(body.result).trim().slice(0, 300); d.resolvedN++; }
      r.unseen = true;
      return null;
    });
    if (err) return err;
    return json({ ok: true });
  }

  return json({ ok: false, code: "not_found" }, 404);
}
