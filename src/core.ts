// Pure logic shared by the Worker routes (no Cloudflare imports, so it can be tested in Node).
export type Rec = Record<string, any>;

export type DemoUser = {
  id: string;
  login: string;
  name: string;
  role: "resident" | "employee" | "admin";
  svc: string | null;
  pass: string;
};

export const DEMO_USERS: DemoUser[] = [
  { id: "u1", login: "turgyn", name: "Дәурен К.", role: "resident", svc: null, pass: "Turgyn#2026" },
  { id: "u2", login: "test", name: "Сынақ тұрғын", role: "resident", svc: null, pass: "Test#2026" },
  { id: "e-light", login: "gulnar", name: "Гүлнәр", role: "employee", svc: "light", pass: "Qyzmet#2026" },
  { id: "e-road", login: "ermek", name: "Ермек", role: "employee", svc: "road", pass: "Qyzmet#2026" },
  { id: "e-green", login: "serik", name: "Серік", role: "employee", svc: "green", pass: "Qyzmet#2026" },
  { id: "e-emerg", login: "bauyrzhan", name: "Бауыржан", role: "employee", svc: "emerg", pass: "Qyzmet#2026" },
  { id: "e-water", login: "nurlan", name: "Нұрлан", role: "employee", svc: "water", pass: "Qyzmet#2026" },
  { id: "a1", login: "akimshi", name: "Әкімші", role: "admin", svc: null, pass: "Akimshi#2026" },
];

const ITER = 50000;
const enc = new TextEncoder();

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
export function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export function randomHex(n: number): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(n)));
}
export async function hashPassword(pw: string, saltHex: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex) as BufferSource, iterations: ITER },
    key,
    256,
  );
  return bytesToHex(new Uint8Array(bits));
}
export async function sha256Hex(s: string): Promise<string> {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
export function readCookie(header: string | null, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/* ---------- Shared application state ---------- */
export const SHARED_KEYS = ["reqs", "nextId", "createdN", "createdByCat", "resolvedN"] as const;

/** The seed stores timestamps as negative offsets from "now"; shift them to real time. */
export function shiftSeed(seed: Rec, now: number): Rec {
  const d = JSON.parse(JSON.stringify(seed));
  for (const r of d.reqs) {
    r.created += now;
    r.updated += now;
    for (const h of r.hist) h.t += now;
    for (const n of r.notes) n.t += now;
  }
  return d;
}

const TRANSITIONS: Record<string, string[]> = {
  admin: ["NEW>REVIEW", "REVIEW>ACCEPTED", "REVIEW>REJECTED"],
  employee: ["ACCEPTED>IN_PROGRESS", "IN_PROGRESS>DONE"],
};

function sameWithout(a: Rec, b: Rec, skip: string[]): boolean {
  const ks = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of ks) {
    if (skip.includes(k)) continue;
    if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) return false;
  }
  return true;
}

export function validateShape(d: Rec | null | undefined): string | null {
  if (!d || typeof d !== "object") return "bad_shape";
  if (!Array.isArray(d.reqs) || d.reqs.length > 1000) return "bad_shape";
  if (typeof d.nextId !== "number" || typeof d.createdN !== "number" || typeof d.resolvedN !== "number") return "bad_shape";
  if (!d.createdByCat || typeof d.createdByCat !== "object") return "bad_shape";
  const seen = new Set<number>();
  for (const r of d.reqs) {
    if (!r || typeof r.id !== "number" || seen.has(r.id)) return "bad_shape";
    seen.add(r.id);
    if (typeof r.owner !== "string" || typeof r.status !== "string") return "bad_shape";
  }
  return null;
}

/** Returns null when the change is allowed for this user, otherwise a reason. */
export function authorize(
  user: { id: string; role: string; svc: string | null },
  oldD: Rec,
  newD: Rec,
): string | null {
  const bad = validateShape(newD);
  if (bad) return bad;
  const before = new Map<number, Rec>();
  for (const r of oldD.reqs) before.set(r.id, r);
  const after = new Set<number>();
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
