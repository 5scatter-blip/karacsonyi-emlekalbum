import { getStore } from "@netlify/blobs";
import { createHmac, timingSafeEqual, randomUUID } from "node:crypto";

const store = getStore("karacsonyi-emlekalbum");
const MAX_FILE_SIZE = 8 * 1024 * 1024;
const ALLOWED_TYPES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });
}

function cookieValue(request, name) {
  const cookie = request.headers.get("cookie") || "";
  const part = cookie.split(";").map(v => v.trim()).find(v => v.startsWith(`${name}=`));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
}

function sign(value, secret) {
  return createHmac("sha256", secret).update(value).digest("hex");
}

function validSession(request) {
  const secret = process.env.SESSION_SECRET;
  if (!secret) return false;
  const token = cookieValue(request, "album_session");
  const [expires, signature] = token.split(".");
  if (!expires || !signature || !/^\d+$/.test(expires) || Number(expires) < Date.now()) return false;
  const expected = sign(expires, secret);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function readManifest() {
  const raw = await store.get("manifest.json", { type: "text" });
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function parseUpload(request) {
  const contentType = request.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    const body = await request.json();
    if (typeof body.data !== "string" || !body.data) return null;
    // Reject malformed or unexpectedly large base64 payloads before decoding.
    if (body.data.length > Math.ceil(MAX_FILE_SIZE * 4 / 3) + 8) {
      throw Object.assign(new Error("A kép legfeljebb 8 MB lehet."), { status: 413 });
    }
    const buffer = Buffer.from(body.data, "base64");
    return { buffer, name: String(body.name || "Kép"), type: String(body.type || "") };
  }

  const form = await request.formData();
  const file = form.get("photo");
  if (!file || typeof file.arrayBuffer !== "function") return null;
  return { buffer: Buffer.from(await file.arrayBuffer()), name: String(file.name || "Kép"), type: String(file.type || "") };
}

export default async (request) => {
  try {
    const url = new URL(request.url);
    const action = url.searchParams.get("action") || "list";

    if (request.method === "POST" && action === "login") {
      const expectedPassword = process.env.SITE_PASSWORD || "red";
      const body = await request.json().catch(() => ({}));
      const supplied = typeof body.password === "string" ? body.password : "";
      const suppliedBuf = Buffer.from(supplied);
      const expectedBuf = Buffer.from(expectedPassword);
      const matches = suppliedBuf.length === expectedBuf.length && timingSafeEqual(suppliedBuf, expectedBuf);
      if (!matches) return json({ error: "Hibás jelszó." }, 401);
      if (!process.env.SESSION_SECRET) return json({ error: "A Netlify SESSION_SECRET beállítása hiányzik." }, 503);

      const expires = String(Date.now() + 12 * 60 * 60 * 1000);
      const token = `${expires}.${sign(expires, process.env.SESSION_SECRET)}`;
      return json({ ok: true }, 200, {
        "Set-Cookie": `album_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`
      });
    }

    if (!validSession(request)) return json({ error: "Jelentkezz be az album megtekintéséhez." }, 401);

    if (request.method === "GET" && action === "list") {
      const photos = await readManifest();
      photos.sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
      return json({ photos, count: photos.length });
    }

    if (request.method === "GET" && action === "image") {
      const id = url.searchParams.get("id");
      if (!id || !/^[a-f0-9-]{36}$/i.test(id)) return json({ error: "Érvénytelen képazonosító." }, 400);
      const manifest = await readManifest();
      const photo = manifest.find(item => item.id === id);
      if (!photo) return json({ error: "A kép nem található." }, 404);
      const image = await store.get(`photo/${id}`, { type: "arrayBuffer" });
      if (!image) return json({ error: "A kép nem található." }, 404);
      return new Response(image, {
        headers: { "Content-Type": photo.type || "image/jpeg", "Cache-Control": "private, max-age=3600" }
      });
    }

    if (request.method === "POST" && action === "upload") {
      const uploaded = await parseUpload(request);
      if (!uploaded) return json({ error: "Válassz ki egy képet." }, 400);
      if (!ALLOWED_TYPES.has(uploaded.type)) return json({ error: "JPG, PNG, WEBP vagy GIF képet tölthetsz fel." }, 415);
      if (!uploaded.buffer.length) return json({ error: "A kiválasztott kép üres." }, 400);
      if (uploaded.buffer.length > MAX_FILE_SIZE) return json({ error: "A kép legfeljebb 8 MB lehet." }, 413);

      const id = randomUUID();
      await store.set(`photo/${id}`, uploaded.buffer, { metadata: { contentType: uploaded.type } });
      const manifest = await readManifest();
      manifest.push({
        id,
        name: uploaded.name.slice(0, 120),
        type: uploaded.type,
        size: uploaded.buffer.length,
        createdAt: new Date().toISOString()
      });
      await store.set("manifest.json", JSON.stringify(manifest), { metadata: { contentType: "application/json" } });
      return json({ ok: true, id });
    }

    return json({ error: "Nem támogatott kérés." }, 405);
  } catch (error) {
    console.error("Album function error:", error);
    return json({ error: error.status ? error.message : "A művelet nem sikerült. Próbáld újra." }, error.status || 500);
  }
};

export const config = { path: "/.netlify/functions/photos" };
