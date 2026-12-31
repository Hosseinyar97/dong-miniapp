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
    myMemberId: null, claimedMemberIds: [],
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

const ali = { id: 222, first_name: "Ali", username: "ali" };
const third = { id: 333, first_name: "Third", username: "third" };

test("claim links a Telegram account to one member, exclusively", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein);
  const initA = await makeInitData(ali);
  await worker.fetch(req("PUT", "/api/state", initH, { version: 0, state: state1 }), env);

  // Unknown member and unauthenticated claims are rejected.
  assert.equal((await worker.fetch(
    req("POST", "/api/claim", initH, { memberId: "zzz" }), env)).status, 404);
  assert.equal((await worker.fetch(
    req("POST", "/api/claim", null, { memberId: "a" }), env)).status, 401);

  let res = await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).myMemberId, "a");

  // Ali cannot take Hossein's member, but can claim his own.
  assert.equal((await worker.fetch(
    req("POST", "/api/claim", initA, { memberId: "a" }), env)).status, 409);
  res = await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);
  assert.equal(res.status, 200);

  // State reports my link + claimed members, never other Telegram ids.
  res = await worker.fetch(req("GET", "/api/state", initH), env);
  const doc = await res.json();
  assert.equal(doc.myMemberId, "a");
  assert.deepEqual([...doc.claimedMemberIds].sort(), ["a", "b"]);
  assert.ok(!JSON.stringify(doc).includes("222"));

  res = await worker.fetch(req("GET", "/api/me", initA), env);
  assert.equal((await res.json()).memberId, "b");
});

test("only the recipient can approve a pending receipt payment", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein); // member a (recipient)
  const initA = await makeInitData(ali);     // member b (payer)
  const initT = await makeInitData(third);   // unclaimed
  const pending = {
    ...state1,
    payments: [{ id: "p1", fromId: "b", toId: "a", amount: 225000, status: "pending", receiptId: "r-1", at: 2 }],
  };
  await worker.fetch(req("PUT", "/api/state", initH, { version: 0, state: state1 }), env);
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);
  let res = await worker.fetch(req("PUT", "/api/state", initA, { version: 1, state: pending }), env);
  assert.equal(res.status, 200); // version 2

  const approved = {
    ...pending,
    payments: [{ ...pending.payments[0], status: "paid" }],
  };
  // Payer approving their own receipt, and a third party, are refused.
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initA, { version: 2, state: approved }), env)).status, 403);
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initT, { version: 2, state: approved }), env)).status, 403);
  // Third party rejecting, and tampering with the amount, are refused.
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initT, { version: 2, state: state1 }), env)).status, 403);
  const tampered = { ...pending, payments: [{ ...pending.payments[0], amount: 1 }] };
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initH, { version: 2, state: tampered }), env)).status, 403);

  // The recipient approves.
  res = await worker.fetch(req("PUT", "/api/state", initH, { version: 2, state: approved }), env);
  assert.equal(res.status, 200); // version 3

  // A new pending payment can be cancelled by the payer, rejected by
  // the recipient, but not removed by a third party.
  const pending2 = {
    ...approved,
    payments: [...approved.payments,
      { id: "p2", fromId: "b", toId: "a", amount: 1000, status: "pending", receiptId: "r-2", at: 3 }],
  };
  res = await worker.fetch(req("PUT", "/api/state", initA, { version: 3, state: pending2 }), env);
  assert.equal(res.status, 200); // version 4
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initT, { version: 4, state: approved }), env)).status, 403);
  res = await worker.fetch(req("PUT", "/api/state", initA, { version: 4, state: approved }), env);
  assert.equal(res.status, 200); // payer cancelled
});

test("direct payment without receipt also needs the recipient's approval", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein); // member a (recipient)
  const initA = await makeInitData(ali);     // member b (payer)
  const initT = await makeInitData(third);   // unclaimed
  await worker.fetch(req("PUT", "/api/state", initH, { version: 0, state: state1 }), env);
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);

  const paid = {
    ...state1,
    payments: [{ id: "p1", fromId: "b", toId: "a", amount: 225000, status: "paid", at: 2 }],
  };
  // Neither the payer nor a third party can record it already-confirmed.
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initA, { version: 1, state: paid }), env)).status, 403);
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initT, { version: 1, state: paid }), env)).status, 403);

  // The payer records it pending; only the recipient can approve it.
  const pending = {
    ...state1,
    payments: [{ ...paid.payments[0], status: "pending" }],
  };
  let res = await worker.fetch(req("PUT", "/api/state", initA, { version: 1, state: pending }), env);
  assert.equal(res.status, 200); // version 2
  assert.equal((await worker.fetch(
    req("PUT", "/api/state", initA, { version: 2, state: paid }), env)).status, 403);
  res = await worker.fetch(req("PUT", "/api/state", initH, { version: 2, state: paid }), env);
  assert.equal(res.status, 200); // version 3

  // The recipient recording a payment themselves confirms it at once.
  const paidByRecipient = {
    ...paid,
    payments: [...paid.payments,
      { id: "p2", fromId: "b", toId: "a", amount: 1000, status: "paid", at: 3 }],
  };
  res = await worker.fetch(
    req("PUT", "/api/state", initH, { version: 3, state: paidByRecipient }), env);
  assert.equal(res.status, 200);
});

test("receipt deletion is limited to uploader or payment parties", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein);
  const initT = await makeInitData(third);
  const image = "data:image/jpeg;base64,/9j/4AAQSkZJRg==";
  let res = await worker.fetch(req("POST", "/api/receipts", initH, { image }), env);
  const { id } = await res.json();
  assert.equal((await worker.fetch(req("DELETE", `/api/receipts/${id}`, initT), env)).status, 403);
  res = await worker.fetch(req("DELETE", `/api/receipts/${id}`, initH), env);
  assert.equal(res.status, 200);
});

/* ---- صندوق توسعه ملی آشاوین (fund) ---- */
const aliUser = { id: 222, first_name: "Ali", username: "ali" };
const fundSeed = {
  members: [{ id: "a", name: "حسین" }, { id: "b", name: "علی" }],
  transactions: [], treasurerId: "a", goal: { title: "سرور گروه", amount: 5000000 },
};

test("fund: members seeded from dong ledger, separate state round-trip", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: state1 }), env);
  let res = await worker.fetch(req("GET", "/api/fund/state", init), env);
  assert.equal(res.status, 200);
  let doc = await res.json();
  assert.equal(doc.version, 0);
  assert.deepEqual(doc.state.members, state1.members);
  assert.deepEqual(doc.state.transactions, []);

  res = await worker.fetch(req("PUT", "/api/fund/state", init,
    { version: 0, state: fundSeed }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).version, 1);

  // dong ledger untouched by the fund write
  doc = await (await worker.fetch(req("GET", "/api/state", init), env)).json();
  assert.deepEqual(doc.state, state1);
});

test("fund: only the treasurer confirms deposits/expenses", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein);
  const initA = await makeInitData(aliUser);
  await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 0, state: fundSeed }), env);
  // claim identities: hossein=a (treasurer), ali=b
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);

  const deposit = { id: "t1", type: "deposit", memberId: "b", title: "واریز ماهانه",
    amount: 1000000, status: "pending", createdByMemberId: "b", at: 1 };
  // ali cannot record his own deposit as already confirmed
  let res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 1, state: { ...fundSeed,
      transactions: [{ ...deposit, status: "confirmed" }] } }), env);
  assert.equal(res.status, 403);
  // pending is fine
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 1, state: { ...fundSeed, transactions: [deposit] } }), env);
  assert.equal(res.status, 200);
  // ali cannot confirm it himself
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 2, state: { ...fundSeed,
      transactions: [{ ...deposit, status: "confirmed" }] } }), env);
  assert.equal(res.status, 403);
  // treasurer confirms
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 2, state: { ...fundSeed,
      transactions: [{ ...deposit, status: "confirmed" }] } }), env);
  assert.equal(res.status, 200);
  // ali cannot delete the confirmed deposit, nor take over as treasurer
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 3, state: { ...fundSeed, transactions: [] } }), env);
  assert.equal(res.status, 403);
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 3, state: { ...fundSeed, treasurerId: "b",
      transactions: [{ ...deposit, status: "confirmed" }] } }), env);
  assert.equal(res.status, 403);
});

test("fund: rejects malformed fund state and stale versions", async () => {
  const env = makeEnv();
  const init = await makeInitData(hossein);
  let res = await worker.fetch(req("PUT", "/api/fund/state", init,
    { version: 0, state: { members: [], transactions: [{ id: "x" }] } }), env);
  assert.equal(res.status, 400);
  await worker.fetch(req("PUT", "/api/fund/state", init,
    { version: 0, state: fundSeed }), env);
  res = await worker.fetch(req("PUT", "/api/fund/state", init,
    { version: 0, state: fundSeed }), env);
  assert.equal(res.status, 409);
});

test("fund: first treasurer picks themselves, registers card, handover sets balance", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein);
  const initA = await makeInitData(aliUser);
  const noTreasurer = {
    members: fundSeed.members, transactions: [],
    treasurerId: null, treasurerCard: null, goal: null,
  };
  let res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 0, state: noTreasurer }), env);
  assert.equal(res.status, 200);
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);

  const cardA = "4242424242424242";
  const cardB = "5555555555554444";
  // ali cannot appoint hossein as the first treasurer
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 1, state: { ...noTreasurer, treasurerId: "a", treasurerCard: cardA } }), env);
  assert.equal(res.status, 403);
  // the first treasurer must register their card in the same step
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: { ...noTreasurer, treasurerId: "a" } }), env);
  assert.equal(res.status, 403);
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: { ...noTreasurer, treasurerId: "a", treasurerCard: cardA } }), env);
  assert.equal(res.status, 200);
  const withA = { ...noTreasurer, treasurerId: "a", treasurerCard: cardA };
  // nobody else may change the treasurer's card
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 2, state: { ...withA, treasurerCard: cardB } }), env);
  assert.equal(res.status, 403);
  // the treasurer can deposit to their own account, confirmed at once
  const selfDeposit = { id: "d1", type: "deposit", memberId: "a",
    title: "واریز خزانه‌دار", amount: 500000, status: "confirmed",
    createdByMemberId: "a", at: 2 };
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 2, state: { ...withA, transactions: [selfDeposit] } }), env);
  assert.equal(res.status, 200);
  // handover must clear the old card; the new treasurer registers their own
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 3, state: { ...withA, treasurerId: "b",
      transactions: [selfDeposit] } }), env);
  assert.equal(res.status, 403);
  // handover with handed-over balance 300k (ledger said 500k): the
  // difference is a transparent handover adjustment, not a recount
  const handover = { id: "h1", type: "handover", direction: "out",
    memberId: "b", title: "موجودی تحویلی از خزانه‌دار قبلی",
    amount: 200000, status: "confirmed", createdByMemberId: "a", at: 3 };
  const withB = { ...noTreasurer, treasurerId: "b", treasurerCard: null,
    transactions: [selfDeposit, handover] };
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 3, state: withB }), env);
  assert.equal(res.status, 200);
  // new treasurer registers their own card
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 4, state: { ...withB, treasurerCard: cardB } }), env);
  assert.equal(res.status, 200);
  const withBCard = { ...withB, treasurerCard: cardB };
  // previous treasurer can no longer touch the card or set the balance
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 5, state: { ...withBCard, treasurerCard: cardA } }), env);
  assert.equal(res.status, 403);
  const adjust = { id: "h2", type: "handover", direction: "in",
    memberId: "b", title: "ثبت موجودی خزانه", amount: 100000,
    status: "confirmed", createdByMemberId: "b", at: 4 };
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 5, state: { ...withBCard,
      transactions: [...withBCard.transactions, adjust] } }), env);
  assert.equal(res.status, 403);
  // ...but the new treasurer can set the treasury balance after handover
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 5, state: { ...withBCard,
      transactions: [...withBCard.transactions, adjust] } }), env);
  assert.equal(res.status, 200);
  // malformed card / pending handover are rejected as bad state
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 6, state: { ...withBCard, treasurerCard: "123" } }), env);
  assert.equal(res.status, 400);
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 6, state: { ...withBCard, transactions: [
      ...withBCard.transactions, { ...adjust, id: "h3", status: "pending" }] } }), env);
  assert.equal(res.status, 400);
  const doc = await (await worker.fetch(req("GET", "/api/fund/state", initA), env)).json();
  assert.equal(doc.state.treasurerId, "b");
  assert.equal(doc.state.treasurerCard, cardB);
});

test("fund: treasurer IBAN (شبا) is optional, owner-only, cleared on handover", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein);
  const initA = await makeInitData(aliUser);
  const noTreasurer = {
    members: fundSeed.members, transactions: [],
    treasurerId: null, treasurerCard: null, treasurerIban: null, goal: null,
  };
  // synthetic IBANs with valid mod-97 check digits
  const ibanA = "IR641234567890123456789012";
  const ibanB = "IR449876543210987654321098";
  let res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 0, state: noTreasurer }), env);
  assert.equal(res.status, 200);
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);
  // first treasurer registers card + IBAN together
  const withA = { ...noTreasurer, treasurerId: "a",
    treasurerCard: "4242424242424242", treasurerIban: ibanA };
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: withA }), env);
  assert.equal(res.status, 200);
  // nobody else may change or clear the treasurer's IBAN
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 2, state: { ...withA, treasurerIban: ibanB } }), env);
  assert.equal(res.status, 403);
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 2, state: { ...withA, treasurerIban: null } }), env);
  assert.equal(res.status, 403);
  // once registered the IBAN can be replaced but not cleared,
  // and a bad check digit is malformed state
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 2, state: { ...withA, treasurerIban: null } }), env);
  assert.equal(res.status, 403);
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 2, state: { ...withA, treasurerIban: "IR001234567890123456789012" } }), env);
  assert.equal(res.status, 400);
  // handover must clear the old IBAN along with the card
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 2, state: { ...withA, treasurerId: "b", treasurerCard: null } }), env);
  assert.equal(res.status, 403);
  const withB = { ...noTreasurer, treasurerId: "b" };
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 2, state: withB }), env);
  assert.equal(res.status, 200);
  // new treasurer registers their own card + IBAN; IBAN stays optional
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 3, state: { ...withB, treasurerCard: "5555555555554444",
      treasurerIban: ibanB } }), env);
  assert.equal(res.status, 200);
  const doc = await (await worker.fetch(req("GET", "/api/fund/state", initA), env)).json();
  assert.equal(doc.state.treasurerId, "b");
  assert.equal(doc.state.treasurerIban, ibanB);
});

test("fund: only the treasurer may spend from the treasury", async () => {
  const env = makeEnv();
  const initH = await makeInitData(hossein);
  const initA = await makeInitData(aliUser);
  // seed includes a pending expense in ali's name (pre-rule leftover)
  const legacy = { id: "x0", type: "expense", memberId: "b", title: "خرج قدیمی",
    amount: 100000, status: "pending", createdByMemberId: "b", at: 1 };
  const seed = { ...fundSeed, transactions: [legacy] };
  await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 0, state: seed }), env);
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
  await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);

  const aliExpense = { id: "x1", type: "expense", memberId: "b", title: "سرور",
    amount: 200000, status: "pending", createdByMemberId: "b", at: 2 };
  // ali cannot record an expense at all, pending or confirmed
  let res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 1, state: { ...seed, transactions: [legacy, aliExpense] } }), env);
  assert.equal(res.status, 403);
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 1, state: { ...seed,
      transactions: [legacy, { ...aliExpense, status: "confirmed" }] } }), env);
  assert.equal(res.status, 403);
  // nor can ali record one in the treasurer's name
  res = await worker.fetch(req("PUT", "/api/fund/state", initA,
    { version: 1, state: { ...seed,
      transactions: [legacy, { ...aliExpense, memberId: "a" }] } }), env);
  assert.equal(res.status, 403);
  // the treasurer cannot confirm the legacy expense in ali's name
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: { ...seed,
      transactions: [{ ...legacy, status: "confirmed" }] } }), env);
  assert.equal(res.status, 403);
  // nor record an expense in someone else's name
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: { ...seed, transactions: [legacy,
      { ...aliExpense, id: "x2", status: "confirmed", createdByMemberId: "a" }] } }), env);
  assert.equal(res.status, 403);
  // the treasurer spends in their own name, confirmed at once,
  // and can delete the legacy pending expense in the same write
  const own = { id: "x3", type: "expense", memberId: "a", title: "دامنه",
    amount: 300000, status: "confirmed", createdByMemberId: "a", at: 3 };
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: { ...seed, transactions: [own] } }), env);
  assert.equal(res.status, 200);

  // with no treasurer set, nobody can spend yet
  const env2 = makeEnv();
  const noTreasurer = { members: fundSeed.members, transactions: [],
    treasurerId: null, treasurerCard: null, goal: null };
  await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 0, state: noTreasurer }), env2);
  await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env2);
  res = await worker.fetch(req("PUT", "/api/fund/state", initH,
    { version: 1, state: { ...noTreasurer, transactions: [own] } }), env2);
  assert.equal(res.status, 403);
});

/* ---- group announcements ---- */
function captureTelegram() {
  const sent = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    sent.push({ url: String(url), body: JSON.parse(opts.body) });
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  return { sent, restore: () => { globalThis.fetch = original; } };
}

test("announces dong expense/payment and fund deposit/expense to the group with mentions", async () => {
  const cap = captureTelegram();
  try {
    const env = makeEnv({ GROUP_CHAT_ID: "-1001234567890",
      DONG_TOPIC_ID: "1111", FUND_GROUP_CHAT_ID: "-1009999999999",
      FUND_TOPIC_ID: "2222" });
    const initH = await makeInitData(hossein);
    const initA = await makeInitData(aliUser);
    // initial import is not announced
    await worker.fetch(req("PUT", "/api/state", initH, { version: 0, state: state1 }), env);
    assert.equal(cap.sent.length, 0);
    await worker.fetch(req("POST", "/api/claim", initH, { memberId: "a" }), env);
    await worker.fetch(req("POST", "/api/claim", initA, { memberId: "b" }), env);

    // new expense by ali (payer ali, shared with hossein)
    const withExpense = { ...state1, expenses: [...state1.expenses,
      { id: "e2", title: "پیتزا", amount: 600000, payerId: "b",
        participantIds: ["a", "b"], at: 5 }] };
    let res = await worker.fetch(req("PUT", "/api/state", initA,
      { version: 1, state: withExpense }), env);
    assert.equal(res.status, 200);
    assert.equal(cap.sent.length, 1);
    let msg = cap.sent[0];
    assert.ok(msg.url.includes("/sendMessage"));
    assert.equal(msg.body.chat_id, -1001234567890);
    assert.equal(msg.body.message_thread_id, 1111); // dong topic only
    assert.equal(msg.body.parse_mode, "HTML");
    assert.ok(msg.body.text.includes("پیتزا"));
    assert.ok(msg.body.text.includes("tg://user?id=222")); // ali mentioned
    assert.ok(msg.body.text.includes("tg://user?id=111")); // hossein mentioned
    assert.ok(msg.body.text.includes("۶۰۰٬۰۰۰ تومان"));

    // pending payment hossein -> ali, then ali approves
    const pending = { ...withExpense, payments: [
      { id: "p9", fromId: "a", toId: "b", amount: 300000, status: "pending", at: 6 }] };
    await worker.fetch(req("PUT", "/api/state", initH, { version: 2, state: pending }), env);
    assert.equal(cap.sent.length, 2);
    assert.ok(cap.sent[1].body.text.includes("۳۰۰٬۰۰۰ تومان"));
    const paid = { ...pending, payments: [{ ...pending.payments[0], status: "paid" }] };
    await worker.fetch(req("PUT", "/api/state", initA, { version: 3, state: paid }), env);
    assert.equal(cap.sent.length, 3);

    // fund: ali deposits (pending), treasurer hossein confirms, then spends
    const fund = { members: state1.members, transactions: [],
      treasurerId: "a", treasurerCard: "4242424242424242", goal: null };
    await worker.fetch(req("PUT", "/api/fund/state", initH, { version: 0, state: fund }), env);
    assert.equal(cap.sent.length, 3); // fund initial import silent too
    const dep = { id: "d9", type: "deposit", memberId: "b", title: "واریز",
      amount: 1000000, status: "pending", createdByMemberId: "b", at: 7 };
    await worker.fetch(req("PUT", "/api/fund/state", initA,
      { version: 1, state: { ...fund, transactions: [dep] } }), env);
    assert.equal(cap.sent.length, 4);
    assert.equal(cap.sent[3].body.chat_id, -1009999999999); // fund group
    assert.equal(cap.sent[3].body.message_thread_id, 2222); // fund topic
    assert.ok(cap.sent[3].body.text.includes("tg://user?id=222"));
    assert.ok(cap.sent[3].body.text.includes("۱٬۰۰۰٬۰۰۰ تومان"));
    const confirmed = { ...fund, transactions: [{ ...dep, status: "confirmed" }] };
    await worker.fetch(req("PUT", "/api/fund/state", initH,
      { version: 2, state: confirmed }), env);
    assert.equal(cap.sent.length, 5);
    const spent = { ...confirmed, transactions: [...confirmed.transactions,
      { id: "x9", type: "expense", memberId: "a", title: "سرور", amount: 400000,
        status: "confirmed", createdByMemberId: "a", at: 8 }] };
    await worker.fetch(req("PUT", "/api/fund/state", initH,
      { version: 3, state: spent }), env);
    assert.equal(cap.sent.length, 6);
    assert.ok(cap.sent[5].body.text.includes("سرور"));
    assert.ok(cap.sent[5].body.text.includes("۶۰۰٬۰۰۰ تومان")); // balance left
  } finally {
    cap.restore();
  }
});

test("announcement failure never breaks saving; no chat id means silent", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("telegram down"); };
  try {
    const env = makeEnv({ GROUP_CHAT_ID: "-1001234567890" });
    const init = await makeInitData(hossein);
    await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: state1 }), env);
    const res = await worker.fetch(req("PUT", "/api/state", init,
      { version: 1, state: { ...state1, expenses: [...state1.expenses,
        { id: "e3", title: "چای", amount: 50000, payerId: "a",
          participantIds: ["a"], at: 9 }] } }), env);
    assert.equal(res.status, 200);
  } finally {
    globalThis.fetch = original;
  }
});

test("dong topic 1 (renamed General topic) announces without message_thread_id", async () => {
  const cap = captureTelegram();
  try {
    const env = makeEnv({ DONG_GROUP_CHAT_ID: "-1003914108892",
      DONG_TOPIC_ID: "1" });
    const init = await makeInitData(hossein);
    await worker.fetch(req("PUT", "/api/state", init, { version: 0, state: state1 }), env);
    const res = await worker.fetch(req("PUT", "/api/state", init,
      { version: 1, state: { ...state1, expenses: [...state1.expenses,
        { id: "e4", title: "نان", amount: 30000, payerId: "a",
          participantIds: ["a"], at: 10 }] } }), env);
    assert.equal(res.status, 200);
    assert.equal(cap.sent.length, 1);
    assert.equal(cap.sent[0].body.chat_id, -1003914108892);
    // Telegram rejects message_thread_id: 1; the General topic is
    // addressed by omitting the field.
    assert.equal("message_thread_id" in cap.sent[0].body, false);
  } finally {
    cap.restore();
  }
});
