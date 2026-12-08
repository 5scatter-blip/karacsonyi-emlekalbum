import { getStore } from '@netlify/blobs';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const store = getStore('karacsonyi-emlekalbum');
const secret = () => process.env.SESSION_SECRET || '';
const password = () => process.env.SITE_PASSWORD || 'red';

const sign = x => createHmac('sha256', secret()).update(x).digest('hex');

const json = (status, data) => new Response(JSON.stringify(data), {
  status,
  headers: {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store'
  }
});

function tokenFrom(req, url) {
  const auth = req.headers.get('authorization') || '';
  return auth.startsWith('Bearer ')
    ? auth.slice(7)
    : (url.searchParams.get('token') || '');
}

function authorized(req, url) {
  const [id, sig] = tokenFrom(req, url).split('.');
  if (!id || !sig || !secret()) return false;
  try {
    const expected = sign(id);
    return sig.length === expected.length &&
      timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
  } catch {
    return false;
  }
}

export default async (req) => {
  const url = new URL(req.url);
  const action = url.searchParams.get('action');

  if (req.method === 'POST' && action === 'login') {
    if (!secret()) {
      return json(503, { error: 'A Netlify SESSION_SECRET beállítása hiányzik.' });
    }

    let body;
    try {
      body = await req.json();
    } catch {
      return json(400, { error: 'Hibás kérés.' });
    }

    if (body.password !== password()) {
      return json(401, { error: 'Hibás jelszó.' });
    }

    const id = randomBytes(24).toString('hex');
    return json(200, { token: id + '.' + sign(id) });
  }

  if (!authorized(req, url)) {
    return json(401, { error: 'Belépés szükséges.' });
  }

  if (req.method === 'GET' && url.searchParams.has('id')) {
    const key = url.searchParams.get('id');
    const data = await store.get(key, { type: 'arrayBuffer' });
    if (!data) return new Response('Not found', { status: 404 });

    const meta = await store.getMetadata(key);
    return new Response(data, {
      headers: {
        'Content-Type': meta?.metadata?.contentType || 'application/octet-stream',
        'Cache-Control': 'private, max-age=300'
      }
    });
  }

  if (req.method === 'GET' && action === 'list') {
    const result = await store.list();
    return json(200, {
      photos: result.blobs.map(item => ({ key: item.key }))
    });
  }

  if (req.method === 'POST' && action === 'upload') {
    const form = await req.formData();
    const file = form.get('file');

    if (!file || typeof file.arrayBuffer !== 'function') {
      return json(400, { error: 'Nem található fájl.' });
    }

    const type = file.type || '';
    if (!['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(type)) {
      return json(415, { error: 'Csak JPG, PNG, WEBP vagy GIF tölthető fel.' });
    }

    if (file.size > 8 * 1024 * 1024) {
      return json(413, { error: 'Egy kép legfeljebb 8 MB lehet.' });
    }

    const key = Date.now() + '-' + randomBytes(5).toString('hex');
    await store.set(key, new Uint8Array(await file.arrayBuffer()), {
      metadata: { contentType: type }
    });

    return json(200, { ok: true });
  }

  return json(405, { error: 'Nem támogatott kérés.' });
};





