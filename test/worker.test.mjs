import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../worker.js";

const BOT_TOKEN = "test-bot-token";
const enc = new TextEncoder();

async function hmac(keyBytes, msg) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
}
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

async function makeInitData(user, token = BOT_TOKEN) {
  const params = new URLSearchParams({
    auth_date: String(Math.floor(Date.now() / 1000)),
    query_id: "AAEtest",
    // Real Telegram clients (Bot API 8.0+) include "signature", and it is
    // part of the bot-token data-check-string (only "hash" is excluded).
    signature: "test-signature",
    user: JSON.stringify(user),
  });
  const check = [...params.entries()].sort().map(([k, v]) => `${k}=${v}`).join("\n");
  const secret = await hmac(enc.encode("WebAppData"), token);
  params.set("hash", hex(await hmac(secret, check)));
  return params.toString();
}

function makeEnv(extra = {}) {
  const store = new Map();
  return {
    BOT_TOKEN,
    DONG_KV: {
      get: async (k) => store.get(k) ?? null,
      put: async (k, v) => store.set(k, v),
      delete: async (k) => store.delete(k),
    },
    ...extra,
  };
}
const req = (method, path, initData, body) =>
  new Request(`https://api.example${path}`, {
    method,
    headers: {
      ...(initData ? { Authorization: `tma ${initData}` } : {}),
      "Content-Type": "application/json",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const hossein = { id: 111, first_name: "Hossein", username: "hossein" };
const state1 = {
  members: [{ id: "a", name: "حسین" }, { id: "b", name: "علی" }],
  expenses: [{ id: "e1", title: "شام", amount: 450000, payerId: "a", participantIds: ["a", "b"], at: 1 }],
};

test("rejects missing and forged initData", async () => {
  const env = makeEnv();
  assert.equal((await worker.fetch(req("GET", "/api/state"), env)).status, 401);
  const forged = await makeInitData(hossein, "wrong-token");
  assert.equal((await worker.fetch(req("GET", "/api/state", forged), env)).status, 401);
});

test("empty ledger, then PUT/GET round-trip with version bump", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  let res = await worker.fetch(req("GET", "/api/state", init), env);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), {
    version: 0, state: { members: [], expenses: [] }, updatedAt: null,
  });

  res = await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: state1 }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).version, 1);

  res = await worker.fetch(req("GET", "/api/state", init), env);
  const doc = await res.json();
  assert.equal(doc.version, 1);
  assert.deepEqual(doc.state, state1);
});

test("stale version gets 409 with the current ledger", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: state1 }), env);
  const res = await worker.fetch(
    req("PUT", "/api/state", init, { version: 0, state: { members: [], expenses: [] } }), env);
  assert.equal(res.status, 409);
  assert.equal((await res.json()).version, 1);
});

test("rejects malformed state", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  const bad = { members: [{ id: "a", name: "" }], expenses: [] };
  const res = await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: bad }), env);
  assert.equal(res.status, 400);
});

test("ALLOWED_USER_IDS restricts access and /api/me reports the id", async () => {
  const env = makeEnv({ ALLOWED_USER_IDS: "222" });
  const init = await makeInitData(hossein);
  assert.equal((await worker.fetch(req("GET", "/api/state", init), env)).status, 403);

  const env2 = makeEnv();
  const res = await worker.fetch(req("GET", "/api/me", init), env2);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).id, 111);
});

test("tolerates whitespace/quotes around the BOT_TOKEN secret", async () => {
  const env = makeEnv({ BOT_TOKEN: `  "${BOT_TOKEN}"\n` });
  const init = await makeInitData(hossein);
  assert.equal((await worker.fetch(req("GET", "/api/state", init), env)).status, 200);
});

test("/api/diag reports bot id and format without leaking the secret", async () => {
  const env = makeEnv({ BOT_TOKEN: " 123456:fake-secret-value " });
  const res = await worker.fetch(req("GET", "/api/diag"), env);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.botId, "123456");
  assert.equal(body.tokenFormatOk, true);
  assert.equal(body.tokenHadWhitespaceOrQuotes, true);
  assert.equal(body.hasKv, true);
  assert.ok(!JSON.stringify(body).includes("fake-secret-value"));
});

test("/api/cards serves BANK_CARDS secret only to authenticated users", async () => {
  const cards = [{ name: "تست", number: "1234567890123456" }];
  const env = makeEnv({ BANK_CARDS: JSON.stringify(cards) });
  assert.equal((await worker.fetch(req("GET", "/api/cards"), env)).status, 401);
  const init = await makeInitData(hossein);
  const res = await worker.fetch(req("GET", "/api/cards", init), env);
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).cards, cards);
  const envBad = makeEnv({ BANK_CARDS: "not-json" });
  const res2 = await worker.fetch(req("GET", "/api/cards", init), envBad);
  assert.deepEqual((await res2.json()).cards, []);
});

test("receipts: upload, fetch and delete, authenticated only", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  const image = "data:image/jpeg;base64,/9j/4AAQSkZJRg==";
  assert.equal((await worker.fetch(req("POST", "/api/receipts", null, { image }), env)).status, 401);
  assert.equal((await worker.fetch(
    req("POST", "/api/receipts", init, { image: "data:text/html;base64,PHNjcmlwdD4=" }), env)).status, 400);
  assert.equal((await worker.fetch(
    req("POST", "/api/receipts", init, { image: "data:image/jpeg;base64," + "A".repeat(800000) }), env)).status, 400);

  let res = await worker.fetch(req("POST", "/api/receipts", init, { image }), env);
  assert.equal(res.status, 200);
  const { id } = await res.json();
  assert.ok(id);

  assert.equal((await worker.fetch(req("GET", `/api/receipts/${id}`), env)).status, 401);
  res = await worker.fetch(req("GET", `/api/receipts/${id}`, init), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).image, image);

  res = await worker.fetch(req("DELETE", `/api/receipts/${id}`, init), env);
  assert.equal(res.status, 200);
  assert.equal((await worker.fetch(req("GET", `/api/receipts/${id}`, init), env)).status, 404);
});

test("state accepts payments (paid/pending + receiptId), rejects bad status", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  const withPayments = {
    ...state1,
    payments: [
      { id: "p1", fromId: "b", toId: "a", amount: 100000, status: "paid", at: 2 },
      { id: "p2", fromId: "b", toId: "a", amount: 125000, status: "pending", receiptId: "r-1", at: 3 },
    ],
  };
  let res = await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: withPayments }), env);
  assert.equal(res.status, 200);
  res = await worker.fetch(req("GET", "/api/state", init), env);
  assert.deepEqual((await res.json()).state, withPayments);

  const bad = { ...state1, payments: [{ id: "p3", fromId: "b", toId: "a", amount: 1, status: "maybe" }] };
  res = await worker.fetch(req("PUT", "/api/state", init, { version: 1, state: bad }), env);
  assert.equal(res.status, 400);
});
