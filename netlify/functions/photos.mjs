import { getStore } from "@netlify/blobs";
import { createHmac, timingSafeEqual, randomUUID } from "node:crypto";

const store = getStore("karacsonyi-emlekalbum");
const MAX_FILE_SIZE = 8 * 1024 * 1024;
const ALLOWED_TYPES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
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
  try { return JSON.parse(raw); } catch { return []; }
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

      if (!process.env.SESSION_SECRET) {
        return json({ error: "A Netlify SESSION_SECRET beállítása hiányzik." }, 503);
      }
      const expires = String(Date.now() + 12 * 60 * 60 * 1000);
      const token = `${expires}.${sign(expires, process.env.SESSION_SECRET)}`;
      return json({ ok: true }, 200, {
        "Set-Cookie": `album_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`
      });
    }

    if (!validSession(request)) return json({ error: "Jelentkezz be az album megtekintéséhez." }, 401);

    if (request.method === "GET" && action === "list") {
      const photos = await readManifest();
      return json({ photos: photos.sort((a, b) => b.createdAt.localeCompare(a.createdAt)) });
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
        headers: { "Content-Type": photo.type, "Cache-Control": "private, max-age=3600" }
      });
    }

    if (request.method === "POST" && action === "upload") {
      const form = await request.formData();
      const file = form.get("photo");
      if (!file || typeof file.arrayBuffer !== "function") return json({ error: "Válassz ki egy képet." }, 400);
      if (!ALLOWED_TYPES.has(file.type)) return json({ error: "JPG, PNG, WEBP vagy GIF képet tölthetsz fel." }, 415);
      if (file.size > MAX_FILE_SIZE) return json({ error: "A kép legfeljebb 8 MB lehet." }, 413);

      const id = randomUUID();
      await store.set(`photo/${id}`, await file.arrayBuffer(), {
        metadata: { contentType: file.type }
      });
      const manifest = await readManifest();
      manifest.push({
        id,
        name: String(file.name || "Kép").slice(0, 120),
        type: file.type,
        size: file.size,
        createdAt: new Date().toISOString()
      });
      await store.set("manifest.json", JSON.stringify(manifest), {
        metadata: { contentType: "application/json" }
      });
      return json({ ok: true });
    }

    return json({ error: "Nem támogatott kérés." }, 405);
  } catch (error) {
    console.error("Album function error:", error);
    return json({ error: "A művelet nem sikerült. Próbáld újra." }, 500);
  }
};

export const config = { path: "/.netlify/functions/photos" };
