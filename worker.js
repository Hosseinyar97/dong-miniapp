/* «دنگ و هزینه‌ها» — shared-ledger backend (Cloudflare Worker + KV)
 *
 * Endpoints (all require a valid Telegram Mini App initData):
 *   GET  /api/state   -> { version, state, updatedAt }
 *   PUT  /api/state   body { version, state } -> { version } | 409 on conflict
 *   GET  /api/me      -> { id, username, first_name }
 *   GET  /api/cards   -> { cards: [{ name, number }] } from the
 *                        BANK_CARDS secret (JSON); authenticated only,
 *                        so card numbers never ship in the public page.
 *   POST /api/receipts  body { image: "data:image/jpeg;base64,..." }
 *                     -> { id } ; the (client-compressed) receipt image
 *                        is stored under its own KV key "receipt:<id>",
 *                        never inside the shared state JSON.
 *   GET  /api/receipts/<id>    -> { image } (authenticated only)
 *   DELETE /api/receipts/<id>  -> { ok: true }
 *
 * Payment status lives in state.payments (optional, for old ledgers):
 *   { id, fromId, toId, amount, status: "paid" | "pending",
 *     receiptId?, at? }
 * "paid" = confirmed (no receipt, or receipt approved); "pending" =
 * receipt attached, waiting for approval. Only the receipt id is kept
 * in state; the image itself is fetched separately when viewed.
 *
 * Auth: header  Authorization: tma <initData>
 *       validated with the bot token (secret BOT_TOKEN) per Telegram docs.
 * Optional env ALLOWED_USER_IDS="123,456" restricts access to those
 * Telegram user ids; when unset, any user who opens the mini app may edit.
 * KV binding: DONG_KV (key "state" plus one "receipt:<id>" per receipt).
 */
"use strict";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400",
};
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS },
  });

const enc = new TextEncoder();
async function hmacSha256(keyBytes, msg) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
}
const toHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/* Tolerate a secret pasted with surrounding whitespace/quotes. */
const cleanToken = (t) => String(t || "").trim().replace(/^["']|["']$/g, "").trim();

/* Validate Telegram initData; returns the parsed user object or null. */
async function validateInitData(initData, botTokenRaw) {
  const botToken = cleanToken(botTokenRaw);
  if (!initData || !botToken) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) return null;
  params.delete("hash");
  const entries = [...params.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const checkString = (list) => list.map(([k, v]) => `${k}=${v}`).join("\n");
  // Telegram's bot-token check hashes all received fields except "hash"
  // ("signature" included). Accept the signature-excluded variant too:
  // either way the HMAC key derives from the bot token, so neither
  // variant can be forged without it.
  const variants = [checkString(entries)];
  if (params.has("signature")) {
    variants.push(checkString(entries.filter(([k]) => k !== "signature")));
  }
  const secretKey = await hmacSha256(enc.encode("WebAppData"), botToken);
  let ok = false;
  for (const variant of variants) {
    const computed = toHex(await hmacSha256(secretKey, variant));
    if (timingSafeEqual(computed, hash.toLowerCase())) ok = true;
  }
  if (!ok) return null;

  const authDate = Number(params.get("auth_date") || 0);
  const now = Math.floor(Date.now() / 1000);
  if (!authDate || now - authDate > 86400 || authDate - now > 300) return null;

  try {
    const user = JSON.parse(params.get("user") || "null");
    return user && typeof user.id === "number" ? user : null;
  } catch {
    return null;
  }
}

const isStr = (v, max) => typeof v === "string" && v.length <= max;
/* Shape/size guard so a bad client cannot store junk in the shared ledger. */
function validState(s) {
  if (!s || !Array.isArray(s.members) || !Array.isArray(s.expenses)) return false;
  if (s.members.length > 100 || s.expenses.length > 5000) return false;
  for (const m of s.members) {
    if (!m || !isStr(m.id, 64) || !isStr(m.name, 100) || !m.name.trim()) return false;
  }
  for (const e of s.expenses) {
    if (!e || !isStr(e.id, 64) || !isStr(e.title, 200) || !isStr(e.payerId, 64)) return false;
    if (!Number.isInteger(e.amount) || e.amount <= 0 || e.amount > 1e12) return false;
    if (!Array.isArray(e.participantIds) || e.participantIds.length > 100) return false;
    if (!e.participantIds.every((id) => isStr(id, 64))) return false;
  }
  if (s.payments !== undefined) {
    if (!Array.isArray(s.payments) || s.payments.length > 5000) return false;
    for (const p of s.payments) {
      if (!p || !isStr(p.id, 64) || !isStr(p.fromId, 64) || !isStr(p.toId, 64)) return false;
      if (!Number.isInteger(p.amount) || p.amount <= 0 || p.amount > 1e12) return false;
      if (p.status !== "paid" && p.status !== "pending") return false;
      if (p.receiptId !== undefined && !isStr(p.receiptId, 64)) return false;
      if (p.at !== undefined && !(typeof p.at === "number" && Number.isFinite(p.at))) return false;
    }
  }
  return true;
}

async function readLedger(env) {
  const raw = await env.DONG_KV.get("state");
  if (!raw) return { version: 0, state: { members: [], expenses: [] }, updatedAt: null };
  try {
    const doc = JSON.parse(raw);
    if (doc && Number.isInteger(doc.version) && validState(doc.state)) return doc;
  } catch { /* fall through to empty */ }
  return { version: 0, state: { members: [], expenses: [] }, updatedAt: null };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (!url.pathname.startsWith("/api/")) return json({ error: "not found" }, 404);
    if (url.pathname === "/api/diag" && request.method === "GET") {
      // Safe diagnostics only: the bot id (public) and format flags,
      // never any part of the secret after the colon.
      const raw = String(env.BOT_TOKEN || "");
      const token = cleanToken(raw);
      const botId = /^\d+$/.test(token.split(":")[0]) ? token.split(":")[0] : null;
      return json({
        build: "diag1",
        hasBotToken: Boolean(raw),
        botId,
        tokenFormatOk: /^\d+:[A-Za-z0-9_-]+$/.test(token),
        tokenHadWhitespaceOrQuotes: raw !== token,
        hasKv: Boolean(env.DONG_KV),
      });
    }
    if (!env.BOT_TOKEN) return json({ error: "BOT_TOKEN secret is not set" }, 500);
    if (!env.DONG_KV) return json({ error: "DONG_KV binding is not set" }, 500);

    const auth = request.headers.get("Authorization") || "";
    const initData = auth.startsWith("tma ") ? auth.slice(4) : "";
    const user = await validateInitData(initData, env.BOT_TOKEN);
    if (!user) return json({ error: "invalid initData" }, 401);

    const allowed = String(env.ALLOWED_USER_IDS || "")
      .split(",").map((x) => x.trim()).filter(Boolean);
    if (allowed.length && !allowed.includes(String(user.id))) {
      return json({ error: "user not allowed", id: user.id }, 403);
    }

    if (url.pathname === "/api/me" && request.method === "GET") {
      return json({ id: user.id, username: user.username || null, first_name: user.first_name || null });
    }

    if (url.pathname === "/api/cards" && request.method === "GET") {
      let cards = [];
      try { cards = JSON.parse(env.BANK_CARDS || "[]"); } catch { cards = []; }
      if (!Array.isArray(cards)) cards = [];
      cards = cards
        .filter((c) => c && isStr(c.name, 100) && c.name.trim() &&
          typeof c.number === "string" && /^\d{16}$/.test(c.number))
        .map((c) => ({ name: c.name, number: c.number }));
      return json({ cards });
    }

    if (url.pathname === "/api/receipts" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      const image = body && body.image;
      // Client compresses to JPEG (max ~1280px) before sending; cap the
      // data URL at ~750 KB of base64 (~560 KB binary) so KV stays light.
      if (typeof image !== "string" || image.length > 786432 ||
          !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(image)) {
        return json({ error: "bad image" }, 400);
      }
      const id = crypto.randomUUID();
      await env.DONG_KV.put("receipt:" + id, JSON.stringify({
        image, uploadedBy: user.id, at: new Date().toISOString(),
      }));
      return json({ id });
    }

    const receiptMatch = url.pathname.match(/^\/api\/receipts\/([A-Za-z0-9-]{1,64})$/);
    if (receiptMatch && request.method === "GET") {
      const raw = await env.DONG_KV.get("receipt:" + receiptMatch[1]);
      if (!raw) return json({ error: "receipt not found" }, 404);
      try {
        const doc = JSON.parse(raw);
        if (doc && typeof doc.image === "string") return json({ image: doc.image });
      } catch { /* fall through */ }
      return json({ error: "receipt not found" }, 404);
    }
    if (receiptMatch && request.method === "DELETE") {
      if (typeof env.DONG_KV.delete === "function") {
        await env.DONG_KV.delete("receipt:" + receiptMatch[1]);
      }
      return json({ ok: true });
    }

    if (url.pathname === "/api/state" && request.method === "GET") {
      return json(await readLedger(env));
    }

    if (url.pathname === "/api/state" && request.method === "PUT") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      if (!body || !Number.isInteger(body.version) || !validState(body.state)) {
        return json({ error: "bad state" }, 400);
      }
      if (JSON.stringify(body.state).length > 262144) return json({ error: "state too large" }, 413);
      const current = await readLedger(env);
      if (body.version !== current.version) {
        return json({ error: "version conflict", ...current }, 409);
      }
      const doc = {
        version: current.version + 1,
        state: body.state,
        updatedAt: new Date().toISOString(),
        updatedBy: user.id,
      };
      await env.DONG_KV.put("state", JSON.stringify(doc));
      return json({ version: doc.version, updatedAt: doc.updatedAt });
    }

    return json({ error: "not found" }, 404);
  },
};
