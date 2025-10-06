// src/worker.js
// Cloudflare Worker -> Firestore view counter
// Endpoints:
//  POST /hit                { key, title?, slug? }    -> increments totals + today's bucket
//  GET  /views/:key                                  -> returns { views }
//  GET  /hot?days=7&limit=10                         -> returns top articles by last N days

const GC_AUTH_URL = "https://oauth2.googleapis.com/token";

// --- util: JSON helpers ---
function j(o, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(o), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      ...extraHeaders,
    },
  });
}

// --- util: simple ip extraction ---
function clientIp(req) {
  return req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for") || "";
}

// --- util: today key YYYYMMDD ---
function dayKey(ts = Date.now(), tz = "Asia/Taipei") {
  const d = new Date(ts);
  // Use locale date string in tz and reformat
  const yyyy = d.toLocaleString("en-CA", { timeZone: tz, year: "numeric" });
  const mm = d.toLocaleString("en-CA", { timeZone: tz, month: "2-digit" });
  const dd = d.toLocaleString("en-CA", { timeZone: tz, day: "2-digit" });
  return `${yyyy}${mm}${dd}`;
}

// --- Google OAuth (SA) with token cache ---
let gAccessToken = null;
let gAccessExp = 0;

async function getAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (gAccessToken && (now < gAccessExp - 60)) return gAccessToken;

  const header = btoa(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const iat = now;
  const exp = now + 3600;

  const claim = {
    iss: env.GOOGLE_SA_EMAIL,
    sub: env.GOOGLE_SA_EMAIL,
    aud: GC_AUTH_URL,
    iat,
    exp,
    scope: "https://www.googleapis.com/auth/datastore",
  };
  const payload = btoa(JSON.stringify(claim));

  const toSign = new TextEncoder().encode(`${header}.${payload}`);
  const pkcs8 = env.GOOGLE_SA_PRIVATE_KEY.replace(/\\n/g, "\n");

  const key = await crypto.subtle.importKey(
    "pkcs8",
    str2ab(pkcs8),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, toSign);
  const signature = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));

  const jwt = `${header}.${payload}.${signature}`;

  const res = await fetch(GC_AUTH_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }),
  });
  if (!res.ok) throw new Error(`token http ${res.status} ${await res.text()}`);
  const j = await res.json();
  gAccessToken = j.access_token;
  gAccessExp = now + Number(j.expires_in || 3600);
  return gAccessToken;
}

function str2ab(str) {
  // PEM to ArrayBuffer
  const lines = str.trim().split("\n");
  const base64 = lines.filter(l => !l.startsWith("-----")).join("");
  const raw = atob(base64);
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
  return buf.buffer;
}

// --- Firestore helpers ---
function docName(env, coll, id) {
  const proj = env.FIREBASE_PROJECT_ID;
  const db = env.FIREBASE_DATABASE_ID || "(default)";
  return `projects/${proj}/databases/${db}/documents/${coll}/${encodeURIComponent(id)}`;
}

async function fsCommit(env, writes) {
  const token = await getAccessToken(env);
  const proj = env.FIREBASE_PROJECT_ID;
  const db = env.FIREBASE_DATABASE_ID || "(default)";
  const url = `https://firestore.googleapis.com/v1/projects/${proj}/databases/${db}/documents:commit`;
  const res = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ writes }),
  });
  if (!res.ok) throw new Error(`commit http ${res.status} ${await res.text()}`);
  return res.json();
}

async function fsGet(env, coll, id) {
  const token = await getAccessToken(env);
  const name = docName(env, coll, id);
  const url = `https://firestore.googleapis.com/v1/${name}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`get http ${res.status} ${await res.text()}`);
  return res.json();
}

async function fsList(env, parentDoc, subcoll) {
  // parentDoc is a fully qualified docName; list immediate subcollection docs
  const token = await getAccessToken(env);
  const url = `https://firestore.googleapis.com/v1/${parentDoc}/${subcoll}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) throw new Error(`list http ${res.status} ${await res.text()}`);
  const j = await res.json();
  return j.documents || [];
}

// --- business logic ---
/**
 * Increment views for key:
 * - articleViews/{key}: views += 1, updatedAt = request time, lastSlug/title stored if provided
 * - viewsDay/{YYYYMMDD}/items/{key}: views += 1
 */
async function incrementView(env, key, meta = {}) {
  const today = dayKey(Date.now(), env.TZ || "Asia/Taipei");

  const mainName = docName(env, "articleViews", key);
  const dayParentName = docName(env, "viewsDay", today);
  const dayItemName = `${dayParentName}/items/${encodeURIComponent(key)}`;

  const mainUpdate = {
    update: {
      name: mainName,
      fields: {
        ...(meta.slug ? { slug: { stringValue: meta.slug } } : {}),
        ...(meta.title ? { title: { stringValue: meta.title } } : {}),
      },
    },
    // empty mask allows upsert
    updateMask: {},
  };

  const mainTransform = {
    transform: {
      document: mainName,
      fieldTransforms: [
        { fieldPath: "views", increment: { integerValue: "1" } },
        { fieldPath: "updatedAt", setToServerValue: "REQUEST_TIME" },
      ],
    },
  };

  const dayParentUpdate = {
    update: {
      name: dayParentName,
      fields: {}, // ensure parent doc exists (optional)
    },
    updateMask: {},
  };

  const dayItemUpdate = {
    update: {
      name: dayItemName,
      fields: {},
    },
    updateMask: {},
  };

  const dayItemTransform = {
    transform: {
      document: dayItemName,
      fieldTransforms: [
        { fieldPath: "views", increment: { integerValue: "1" } },
        { fieldPath: "updatedAt", setToServerValue: "REQUEST_TIME" },
      ],
    },
  };

  await fsCommit(env, [mainUpdate, mainTransform, dayParentUpdate, dayItemUpdate, dayItemTransform]);
}

async function getViews(env, key) {
  const d = await fsGet(env, "articleViews", key);
  if (!d) return 0;
  const v = d.fields?.views?.integerValue || d.fields?.views?.stringValue || "0";
  return Number(v) || 0;
}

/**
 * Compute "hot" by summing last N days in viewsDay/{YYYYMMDD}/items/*
 * This issues up to N list calls and aggregates in the Worker.
 */
async function getHot(env, days = 7, limit = 10) {
  const counts = new Map(); // key -> views in window
  for (let i = 0; i < days; i++) {
    const ts = Date.now() - i * 86400000;
    const dk = dayKey(ts, env.TZ || "Asia/Taipei");
    const parentName = docName(env, "viewsDay", dk);
    let docs = [];
    try {
      docs = await fsList(env, parentName, "items");
    } catch (e) {
      // missing day is ok
      continue;
    }
    for (const doc of docs) {
      const name = doc.name; // full path .../items/{key}
      const key = decodeURIComponent(name.split("/").pop());
      const v = Number(doc.fields?.views?.integerValue || doc.fields?.views?.stringValue || "0") || 0;
      counts.set(key, (counts.get(key) || 0) + v);
    }
  }
  const arr = Array.from(counts.entries()).map(([key, views]) => ({ key, views }));
  arr.sort((a, b) => b.views - a.views);
  return arr.slice(0, limit);
}

// --- simple in-memory debounce per ip+key (30s) ---
const seen = new Map();
function debounced(ip, key, ms = 30000) {
  const now = Date.now();
  const k = `${ip}|${key}`;
  const last = seen.get(k) || 0;
  if (now - last < ms) return true;
  seen.set(k, now);
  return false;
}

// --- router ---
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (req.method === "POST" && url.pathname === "/hit") {
        const body = await req.json().catch(() => ({}));
        const key = (body.documentId || body.key || body.slug || "").trim();
        if (!key) return j({ ok: false, error: "Missing key/documentId/slug" }, 400);

        // light throttle by IP+key
        if (debounced(clientIp(req), key, Number(env.THROTTLE_MS || 30000))) {
          return j({ ok: true, throttled: true });
        }

        await incrementView(env, key, { slug: body.slug, title: body.title });
        return j({ ok: true });
      }

      if (req.method === "GET" && /^\/views\/.+/.test(url.pathname)) {
        const key = decodeURIComponent(url.pathname.replace(/^\/views\//, "")).trim();
        if (!key) return j({ ok: false, error: "Missing key" }, 400);
        const views = await getViews(env, key);
        return j({ ok: true, key, views });
      }

      if (req.method === "GET" && url.pathname === "/hot") {
        const days = Math.max(1, Math.min(31, Number(url.searchParams.get("days") || 7)));
        const limit = Math.max(1, Math.min(50, Number(url.searchParams.get("limit") || 10)));
        const list = await getHot(env, days, limit);
        return j({ ok: true, days, limit, items: list });
      }

      return j({ ok: false, error: "Not found" }, 404);
    } catch (e) {
      return j({ ok: false, error: String(e?.message || e) }, 500);
    }
  },
};
