/* «دنگ و هزینه‌ها» — shared-ledger backend (Cloudflare Worker + KV)
 *
 * Endpoints (all require a valid Telegram Mini App initData):
 *   GET  /api/state   -> { version, state, updatedAt, myMemberId,
 *                          claimedMemberIds }
 *   PUT  /api/state   body { version, state } -> { version } | 409 on conflict
 *   GET  /api/fund/state -> same shape, for «صندوق توسعه ملی آشاوین»
 *                          (fund.html); separate KV key "fund-state",
 *                          members seeded from the dong ledger.
 *   PUT  /api/fund/state body { version, state } -> { version } | 409
 *   GET  /api/me      -> { id, username, first_name, memberId }
 *   POST /api/claim   body { memberId } -> link this Telegram account to
 *                        that ledger member ("من فلانی‌ام"); one account
 *                        per member, re-claiming moves the link.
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
 * "paid" = confirmed by the recipient; "pending" = recorded (with or
 * without a receipt) and waiting for the recipient's approval. Only
 * the receipt id is kept in state; the image itself is fetched
 * separately when viewed.
 *
 * Identity links live outside the shared state (KV key "identities":
 * { byUser: {telegramId: memberId}, byMember: {memberId: telegramId} })
 * so editing the ledger cannot forge who someone is. A pending payment
 * may be approved (pending -> paid) only by the recipient (toId), and
 * rejected (removed while pending) only by the recipient or cancelled
 * by the payer (fromId); a brand-new payment may enter directly as
 * "paid" only when the recipient records it (that recording is the
 * approval), otherwise it must start "pending". Recorded payments
 * are otherwise immutable.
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
  const memberIds = new Set();
  for (const m of s.members) {
    if (!m || !isStr(m.id, 64) || !isStr(m.name, 100) || !m.name.trim()) return false;
    if (memberIds.has(m.id)) return false;
    memberIds.add(m.id);
  }
  for (const e of s.expenses) {
    if (!e || !isStr(e.id, 64) || !isStr(e.title, 200) || !isStr(e.payerId, 64)) return false;
    if (!Number.isInteger(e.amount) || e.amount <= 0 || e.amount > 1e12) return false;
    if (!Array.isArray(e.participantIds) || e.participantIds.length > 100) return false;
    if (!e.participantIds.every((id) => isStr(id, 64))) return false;
  }
  if (s.payments !== undefined) {
    if (!Array.isArray(s.payments) || s.payments.length > 5000) return false;
    const paymentIds = new Set();
    for (const p of s.payments) {
      if (!p || !isStr(p.id, 64) || !isStr(p.fromId, 64) || !isStr(p.toId, 64)) return false;
      if (paymentIds.has(p.id)) return false;
      paymentIds.add(p.id);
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

/* ---- «صندوق توسعه ملی آشاوین» (group development fund) ----
 * state: { members, treasurerId, treasurerCard (16 digits | null),
 *          treasurerIban ("IR" + 24 digits | null, optional),
 *          goal: {title, amount} | null,
 *          transactions: [{ id, type: "deposit" | "expense" | "handover",
 *            memberId, title, amount, category?, note?, receiptId?,
 *            direction?: "in" | "out" (handover only),
 *            status: "confirmed" | "pending", at?, createdByMemberId? }] }
 * Balance = confirmed deposits - confirmed expenses +/- handover
 * adjustments. The first treasurer (خزانه‌دار, the member holding the
 * money) picks themselves and must register their own card number so
 * everyone deposits to that card (an optional IBAN, شبا, may also be
 * registered for پایا/ساتنا deposits); the treasurer may also deposit to
 * their own account (confirmed at once, like any treasurer-recorded
 * transaction). Only the current treasurer may hand the role over;
 * the card and IBAN are cleared on handover and the new treasurer
 * registers their own. A "handover" transaction sets the treasury balance to
 * the amount handed over (the difference is recorded transparently,
 * so money already in the ledger is never counted twice). When a
 * treasurer is set, a deposit recorded by anyone else starts
 * "pending" and only the treasurer may confirm it. Only the treasurer
 * may spend from the treasury: an expense can be recorded only by the
 * treasurer, in the treasurer's own name (and with no treasurer set,
 * no expense can be recorded at all). With no treasurer set, deposits
 * confirm immediately. */
function validIban(iban) {
  if (typeof iban !== "string" || !/^IR\d{24}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + "1827" + iban.slice(2, 4); /* I=18, R=27 */
  let rem = 0;
  for (const ch of rearranged) rem = (rem * 10 + Number(ch)) % 97;
  return rem === 1;
}
function validFundState(s) {
  if (!s || !Array.isArray(s.members) || !Array.isArray(s.transactions)) return false;
  if (s.members.length > 100 || s.transactions.length > 5000) return false;
  const memberIds = new Set();
  for (const m of s.members) {
    if (!m || !isStr(m.id, 64) || !isStr(m.name, 100) || !m.name.trim()) return false;
    if (memberIds.has(m.id)) return false;
    memberIds.add(m.id);
  }
  if (s.treasurerId !== undefined && s.treasurerId !== null && !isStr(s.treasurerId, 64)) return false;
  if (s.treasurerCard !== undefined && s.treasurerCard !== null &&
      !(typeof s.treasurerCard === "string" && /^\d{16}$/.test(s.treasurerCard))) return false;
  if (s.treasurerCard && !s.treasurerId) return false;
  if (s.treasurerIban !== undefined && s.treasurerIban !== null &&
      !validIban(s.treasurerIban)) return false;
  if (s.treasurerIban && !s.treasurerId) return false;
  if (s.goal !== undefined && s.goal !== null) {
    if (!isStr(s.goal.title, 200) || !Number.isInteger(s.goal.amount) ||
        s.goal.amount <= 0 || s.goal.amount > 1e12) return false;
  }
  const txIds = new Set();
  for (const t of s.transactions) {
    if (!t || !isStr(t.id, 64) || txIds.has(t.id)) return false;
    txIds.add(t.id);
    if (t.type !== "deposit" && t.type !== "expense" && t.type !== "handover") return false;
    if (t.type === "handover") {
      if (t.direction !== "in" && t.direction !== "out") return false;
      if (t.status !== "confirmed") return false;
    } else if (t.direction !== undefined) return false;
    if (!isStr(t.memberId, 64) || !isStr(t.title, 200)) return false;
    if (!Number.isInteger(t.amount) || t.amount <= 0 || t.amount > 1e12) return false;
    if (t.status !== "confirmed" && t.status !== "pending") return false;
    if (t.category !== undefined && !isStr(t.category, 100)) return false;
    if (t.note !== undefined && !isStr(t.note, 500)) return false;
    if (t.receiptId !== undefined && !isStr(t.receiptId, 64)) return false;
    if (t.createdByMemberId !== undefined && t.createdByMemberId !== null &&
        !isStr(t.createdByMemberId, 64)) return false;
    if (t.at !== undefined && !(typeof t.at === "number" && Number.isFinite(t.at))) return false;
  }
  return true;
}

async function readFund(env) {
  const raw = await env.DONG_KV.get("fund-state");
  if (raw) {
    try {
      const doc = JSON.parse(raw);
      if (doc && Number.isInteger(doc.version) && validFundState(doc.state)) return doc;
    } catch { /* fall through to seeded empty fund */ }
  }
  /* First run: seed the fund with the dong ledger's members (same ids,
     so Telegram identity links carry over). */
  const ledger = await readLedger(env);
  return {
    version: 0,
    state: {
      members: ledger.state.members.map((m) => ({ id: m.id, name: m.name })),
      transactions: [], treasurerId: null, treasurerCard: null, treasurerIban: null, goal: null,
    },
    updatedAt: null,
  };
}

/* Fund change rule, enforced on every write (see header above).
   Recorded transactions are immutable except pending -> confirmed by
   the treasurer; a pending transaction may be removed by the treasurer,
   its recorder, or (for a deposit) the depositor; a confirmed one only
   by the treasurer. The first treasurer picks themselves and must
   register their own card (IBAN optional); afterwards the role may be
   handed over only by the current treasurer, the card and IBAN are
   cleared on handover, and only the treasurer they belong to may
   register/change them. */
function fundChangeError(currentState, newState, myMemberId, isInitialImport = false) {
  const treasurerId = currentState.treasurerId || null;
  const newTreasurerId = newState.treasurerId || null;
  const currentCard = currentState.treasurerCard || null;
  const newCard = newState.treasurerCard || null;
  const currentIban = currentState.treasurerIban || null;
  const newIban = newState.treasurerIban || null;
  if (!isInitialImport) {
    if (newTreasurerId !== treasurerId && treasurerId && myMemberId !== treasurerId) {
      return "فقط خزانه‌دار فعلی می‌تونه خزانه‌داری رو به یکی دیگه بده.";
    }
    if (!treasurerId && newTreasurerId && myMemberId !== newTreasurerId) {
      return "اولین خزانه‌دار رو خودش انتخاب می‌کنه؛ اول توی «من کی‌ام؟» مشخص کن کی هستی، بعد خودت رو خزانه‌دار کن و شماره کارتت رو ثبت کن.";
    }
    if (!treasurerId && newTreasurerId && !newCard) {
      return "خزانه‌دار باید شماره کارتش رو هم ثبت کنه تا بقیه به همون کارت واریز کنن.";
    }
    if (newCard !== currentCard) {
      /* Clearing the card is part of a handover/removal by the current
         treasurer; registering or changing it is the owning
         treasurer's own act, so nobody can point deposits at a card
         the treasurer never entered. */
      const clearingOnChange = newCard === null && newTreasurerId !== treasurerId;
      if (!clearingOnChange && myMemberId !== newTreasurerId) {
        return "شماره کارت خزانه‌دار رو فقط خودش می‌تونه ثبت یا عوض کنه.";
      }
    }
    if (treasurerId && newTreasurerId && newTreasurerId !== treasurerId && newCard) {
      return "موقع تعویض خزانه‌دار شماره کارت قبلی پاک می‌شه و خزانه‌دار جدید شماره کارت خودش رو ثبت می‌کنه.";
    }
    if (newTreasurerId && newTreasurerId === treasurerId && currentCard && !newCard) {
      return "شماره کارت خزانه‌دار نمی‌تونه خالی بشه؛ شماره کارت جدید رو جایگزین کن.";
    }
    if (newIban !== currentIban) {
      /* Same ownership rule as the card: clearing is part of a
         handover/removal by the current treasurer; registering or
         changing the IBAN is the owning treasurer's own act. */
      const clearingOnChange = newIban === null && newTreasurerId !== treasurerId;
      if (!clearingOnChange && myMemberId !== newTreasurerId) {
        return "شماره شبای خزانه‌دار رو فقط خودش می‌تونه ثبت یا عوض کنه.";
      }
    }
    if (treasurerId && newTreasurerId && newTreasurerId !== treasurerId && newIban) {
      return "موقع تعویض خزانه‌دار شماره شبای قبلی پاک می‌شه و خزانه‌دار جدید شماره شبای خودش رو ثبت می‌کنه.";
    }
    if (newTreasurerId && newTreasurerId === treasurerId && currentIban && !newIban) {
      return "شماره شبای خزانه‌دار نمی‌تونه خالی بشه؛ شماره شبای جدید رو جایگزین کن.";
    }
  }
  const current = new Map((currentState.transactions || []).map((t) => [t.id, t]));
  for (const t of newState.transactions || []) {
    /* Only the treasurer may spend from the treasury, and only in
       their own name; nobody else can record an expense, pending or
       confirmed, and no expense exists before a treasurer is set. */
    if (!isInitialImport && !current.has(t.id) && t.type === "expense" &&
        (!treasurerId || myMemberId !== treasurerId || t.memberId !== treasurerId)) {
      return "فقط خزانه‌دار می‌تونه از خزانه خرج کنه؛ خرج رو خود خزانه‌دار و به اسم خودش ثبت می‌کنه.";
    }
    if (!isInitialImport && !current.has(t.id) && t.status === "confirmed" &&
        treasurerId && myMemberId !== treasurerId) {
      return "تراکنش اول «در انتظار تأیید خزانه‌دار» ثبت می‌شه و بعد از تأیید اون توی موجودی صندوق حساب می‌شه.";
    }
    if (!isInitialImport && !current.has(t.id) && t.type === "handover" &&
        (myMemberId !== treasurerId && myMemberId !== newTreasurerId ||
         t.memberId !== newTreasurerId)) {
      return "موجودی تحویلی خزانه رو فقط خزانه‌دار می‌تونه ثبت کنه.";
    }
  }
  const next = new Map((newState.transactions || []).map((t) => [t.id, t]));
  for (const t of currentState.transactions || []) {
    const q = next.get(t.id);
    if (!q) {
      if (t.status === "confirmed") {
        if (treasurerId && myMemberId !== treasurerId) {
          return "تراکنش تأییدشده رو فقط خزانه‌دار می‌تونه حذف کنه.";
        }
      } else if (treasurerId && myMemberId !== treasurerId &&
                 myMemberId !== t.createdByMemberId && myMemberId !== t.memberId) {
        return "فقط خزانه‌دار یا ثبت‌کننده می‌تونه این تراکنش در انتظار رو حذف کنه.";
      }
      continue;
    }
    if (q.type !== t.type || q.memberId !== t.memberId || q.title !== t.title ||
        q.amount !== t.amount || (q.receiptId || null) !== (t.receiptId || null) ||
        (q.category || null) !== (t.category || null) ||
        (q.note || null) !== (t.note || null) ||
        (q.direction || null) !== (t.direction || null) ||
        (q.createdByMemberId || null) !== (t.createdByMemberId || null)) {
      return "مشخصات تراکنش ثبت‌شده قابل تغییر نیست.";
    }
    if (q.status !== t.status) {
      if (t.status !== "pending" || q.status !== "confirmed") {
        return "وضعیت این تراکنش قابل تغییر نیست.";
      }
      if (treasurerId && myMemberId !== treasurerId) {
        return "فقط خزانه‌دار می‌تونه این تراکنش رو تأیید کنه.";
      }
      /* A pending expense in anyone else's name (recorded before this
         rule) cannot be confirmed into a spend either; delete it. */
      if (t.type === "expense" && treasurerId && t.memberId !== treasurerId) {
        return "فقط خزانه‌دار می‌تونه از خزانه خرج کنه؛ این خرج به اسم خزانه‌دار نیست و تأیید نمی‌شه، حذفش کن.";
      }
    }
  }
  return null;
}

/* Telegram-account <-> member links, kept apart from the editable state. */
async function readIdentities(env) {
  try {
    const doc = JSON.parse((await env.DONG_KV.get("identities")) || "null");
    if (doc && doc.byUser && doc.byMember &&
        typeof doc.byUser === "object" && typeof doc.byMember === "object") {
      return { byUser: { ...doc.byUser }, byMember: { ...doc.byMember } };
    }
  } catch { /* fall through to empty */ }
  return { byUser: {}, byMember: {} };
}
/* What the client may know: its own member id and which members are
   already claimed (never other users' Telegram ids). Links pointing at
   deleted members are ignored. */
function identityInfo(identities, state, userId) {
  const memberIds = new Set(state.members.map((m) => m.id));
  const claimedMemberIds = Object.keys(identities.byMember)
    .filter((id) => memberIds.has(id));
  let myMemberId = identities.byUser[String(userId)] || null;
  if (myMemberId && !memberIds.has(myMemberId)) myMemberId = null;
  return { myMemberId, claimedMemberIds };
}

/* Payment approval rule, enforced on every state write: only the
   recipient may approve a payment — a new payment recorded by anyone
   else (with or without a receipt) must start "pending", and only
   the recipient may move it to "paid" or reject it (the payer may
   cancel their own pending payment); a recorded payment's
   parties/amount/receipt never change. The one exception is the
   initial import (no ledger yet, so no identity could be claimed):
   it may carry payments that were already confirmed on the phone.
   Returns a Persian error for the client, or null when allowed. */
function paymentChangeError(currentState, newState, myMemberId, isInitialImport = false) {
  const current = new Map((currentState.payments || []).map((p) => [p.id, p]));
  for (const p of newState.payments || []) {
    if (!isInitialImport && !current.has(p.id) && p.status === "paid" && myMemberId !== p.toId) {
      return "فقط گیرنده‌ی پول می‌تونه پرداخت رو تأیید کنه؛ پرداخت باید اول در انتظار تأیید ثبت بشه.";
    }
  }
  const next = new Map((newState.payments || []).map((p) => [p.id, p]));
  for (const p of currentState.payments || []) {
    const q = next.get(p.id);
    if (!q) {
      if (p.status === "pending" && myMemberId !== p.toId && myMemberId !== p.fromId) {
        return "فقط گیرنده‌ی پول می‌تونه این پرداخت رو رد کنه.";
      }
      continue;
    }
    if (q.fromId !== p.fromId || q.toId !== p.toId || q.amount !== p.amount ||
        (q.receiptId || null) !== (p.receiptId || null)) {
      return "مشخصات پرداخت ثبت‌شده قابل تغییر نیست.";
    }
    if (q.status !== p.status) {
      if (p.status !== "pending" || q.status !== "paid") {
        return "وضعیت این پرداخت قابل تغییر نیست.";
      }
      if (myMemberId !== p.toId) {
        return "فقط گیرنده‌ی پول می‌تونه این پرداخت رو تأیید کنه.";
      }
    }
  }
  return null;
}

/* ---- group announcements («اطلاع‌رسانی گروهی») ----
 * After every successful state write the old and new ledgers are
 * diffed and each change (new expense, payment recorded/approved/
 * rejected, fund deposit confirmed, treasurer spending, ...) is
 * announced in the Telegram group with a funny, rotating tone and a
 * real mention (tg://user?id=...) of the person who did it, plus the
 * other party where there is one. A member who has not claimed their
 * Telegram identity yet is named in bold instead of mentioned.
 * Chat ids come from plain-text vars: DONG_GROUP_CHAT_ID and
 * FUND_GROUP_CHAT_ID, each falling back to GROUP_CHAT_ID; when none
 * is set, announcements are off. DONG_TOPIC_ID / FUND_TOPIC_ID
 * (forum message_thread_id) route each app's announcements into its
 * own topic; announcements must only go to those topics (the dong
 * topic is the renamed General topic, id 1 — see announce()).
 * Announcing never fails the save:
 * send errors are swallowed. The initial import (version 0) is not
 * announced, so restoring a ledger does not spam the group. */
const escHtml = (s) => String(s ?? "")
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const faNum = (n) => {
  const digits = "۰۱۲۳۴۵۶۷۸۹";
  return String(Math.round(Math.abs(n)))
    .replace(/\B(?=(\d{3})+(?!\d))/g, "٬")
    .replace(/\d/g, (d) => digits[Number(d)]);
};
const faAmount = (n) => `${faNum(n)} تومان`;
const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

function mentioner(state, identities, actorUser, myMemberId) {
  const names = new Map((state.members || []).map((m) => [m.id, m.name]));
  const mention = (memberId) => {
    const name = names.get(memberId) || "یه نفر";
    const tgId = identities.byMember[memberId] ||
      (memberId === myMemberId ? actorUser.id : null);
    return tgId
      ? `<a href="tg://user?id=${tgId}">${escHtml(name)}</a>`
      : `<b>${escHtml(name)}</b>`;
  };
  const actorName = (myMemberId && names.get(myMemberId)) ||
    actorUser.first_name || actorUser.username || "یه نفر";
  const actor = `<a href="tg://user?id=${actorUser.id}">${escHtml(actorName)}</a>`;
  return { mention, actor, names };
}

function dongAnnouncements(oldState, newState, identities, actorUser, myMemberId) {
  const { mention, actor } = mentioner(newState, identities, actorUser, myMemberId);
  const out = [];
  const oldExpenses = new Map((oldState.expenses || []).map((e) => [e.id, e]));
  const newExpenses = new Map((newState.expenses || []).map((e) => [e.id, e]));
  for (const e of newState.expenses || []) {
    if (oldExpenses.has(e.id)) continue;
    const payer = mention(e.payerId);
    const parts = e.participantIds || [];
    const share = parts.length ? Math.round(e.amount / parts.length) : e.amount;
    const who = parts.map((id) => mention(id)).join("، ");
    out.push(pick([
      `🧾 بچه‌ها بچه‌ها! ${actor} یه خرج تازه ثبت کرد: «${escHtml(e.title)}» به مبلغ ${faAmount(e.amount)} 😄 پولش رو ${payer} داده و دنگش بین ${who} تقسیم می‌شه؛ سهم هر نفر حدود ${faAmount(share)}. دفتر دنگ به‌روز شد، کسی قسر درنره! 😏`,
      `💸 خبر فوری از دفتر دنگ! ${actor} خرج «${escHtml(e.title)}» رو ثبت کرد: ${faAmount(e.amount)}، پرداخت‌کننده ${payer} 🙌 شریک‌های این خرج: ${who}. سهم هر نفر تقریباً ${faAmount(share)}؛ لطفاً با لبخند تسویه کنید 😁`,
      `🍽️ یه خرج جدید افتاد توی دفتر! ${actor} نوشت: «${escHtml(e.title)}» — ${faAmount(e.amount)} که ${payer} حساب کرده. دنگ‌خورها: ${who} (نفری حدود ${faAmount(share)}). شمسی همه‌چیز رو زیر نظر داره 👀`,
      `📒 ثبت شد، مهر خورد، رفت توی دفتر! ${actor} خرج «${escHtml(e.title)}» (${faAmount(e.amount)}) رو اضافه کرد؛ پول از جیب ${payer} رفته و سهم ${who} نفری حدود ${faAmount(share)} می‌شه. دمت گرم ${payer} ❤️`,
      `🎲 چرخ دنگ چرخید و این بار نوبت «${escHtml(e.title)}» شد! ${actor} ثبتش کرد: ${faAmount(e.amount)}، پرداخت با ${payer}، تقسیم بین ${who}. سهم هر نفر حدود ${faAmount(share)}؛ آماده‌ی تسویه باشید رفقا 😎`,
    ]));
  }
  for (const e of oldState.expenses || []) {
    if (newExpenses.has(e.id)) continue;
    out.push(pick([
      `🗑️ ${actor} خرج «${escHtml(e.title)}» (${faAmount(e.amount)}) رو از دفتر دنگ حذف کرد. اشتباه شده بود یا پشیمون شد؟ هرچی بود، دیگه نیست! 😅`,
      `🧹 یه خرج از دفتر پرید! ${actor} «${escHtml(e.title)}» به مبلغ ${faAmount(e.amount)} رو پاک کرد. دنگ‌ها رو دوباره حساب کنید رفقا 👀`,
    ]));
  }
  const oldPayments = new Map((oldState.payments || []).map((p) => [p.id, p]));
  const newPayments = new Map((newState.payments || []).map((p) => [p.id, p]));
  for (const p of newState.payments || []) {
    const before = oldPayments.get(p.id);
    const from = mention(p.fromId);
    const to = mention(p.toId);
    if (!before && p.status === "pending") {
      out.push(pick([
        `⏳ ${from} می‌گه ${faAmount(p.amount)} به ${to} داده و منتظر تأییدشه! ${to} جان، رسید رو دیدی؟ تأیید کن تا دفتر آروم بگیره 😄`,
        `💌 یه پرداخت در انتظار تأییده: ${from} مبلغ ${faAmount(p.amount)} برای ${to} ثبت کرده. ${to} عزیز، یه نگاه بنداز و اگه درسته مهر تأیید رو بزن ✅`,
        `🕊️ خبر پرداخت رسید! ${from} مبلغ ${faAmount(p.amount)} به ${to} پرداخت کرده و حالا توپ توی زمین ${to}ـه؛ تأییدش کن رفیق 😏`,
      ]));
    } else if (!before && p.status === "paid") {
      out.push(pick([
        `✅ تسویه شد! ${from} مبلغ ${faAmount(p.amount)} به ${to} داد و ${to} هم تأییدش کرد. دفتر دنگ یه نفس راحت کشید 😌🎉`,
        `🤝 دست دادن و تسویه! پرداخت ${faAmount(p.amount)} از ${from} به ${to} ثبت و تأیید شد. آفرین به این خوش‌حسابی 👏`,
        `💰 پول به صاحبش رسید: ${from} مبلغ ${faAmount(p.amount)} به ${to} پرداخت کرد و کار تمومه. شمسی شاهد بود 👀✨`,
      ]));
    } else if (before && before.status === "pending" && p.status === "paid") {
      out.push(pick([
        `🎉 تأیید شد! ${to} پرداخت ${faAmount(p.amount)} از طرف ${from} رو تأیید کرد. این دنگ هم به خیر و خوشی بسته شد 😄`,
        `✅ ${to} مهر تأیید رو زد: پرداخت ${faAmount(p.amount)} از ${from} قبول شد. خوش‌حساب‌ها رو دوست داریم ❤️`,
        `🏁 خط پایان این پرداخت: ${from} مبلغ ${faAmount(p.amount)} رو داده بود، ${to} هم تأیید کرد. تمام! 😎`,
      ]));
    }
  }
  for (const p of oldState.payments || []) {
    if (newPayments.has(p.id)) continue;
    const from = mention(p.fromId);
    const to = mention(p.toId);
    if (p.status === "pending") {
      out.push(pick([
        `🚫 پرداخت ${faAmount(p.amount)} از ${from} به ${to} رد/لغو شد و از دفتر رفت. ${actor} این تصمیم رو گرفت؛ اگه اشتباهیه دوباره ثبتش کنید 😅`,
        `↩️ یه پرداخت در انتظار از دفتر حذف شد: ${faAmount(p.amount)} از ${from} به ${to}، به دست ${actor}. دنگ همچنان سر جاشه 👀`,
      ]));
    } else {
      out.push(pick([
        `↩️ ${actor} تسویه‌ی ${faAmount(p.amount)} بین ${from} و ${to} رو برگردوند. این بدهی دوباره زنده شد! 😬`,
        `🔙 پرداخت تأییدشده‌ی ${faAmount(p.amount)} از ${from} به ${to} توسط ${actor} لغو شد؛ دفتر دنگ دوباره حساب‌وکتاب می‌خواد 🧮`,
      ]));
    }
  }
  const oldMembers = new Set((oldState.members || []).map((m) => m.id));
  for (const m of newState.members || []) {
    if (oldMembers.has(m.id)) continue;
    out.push(pick([
      `👋 عضو تازه به دفتر دنگ اضافه شد: ${mention(m.id)}! خوش اومدی رفیق، از این به بعد دنگ‌ها شامل تو هم می‌شه 😄`,
      `🎊 ${mention(m.id)} به جمع دنگ‌خورها پیوست! ${actor} ثبتش کرد؛ به خانواده‌ی خوش‌حساب‌ها خوش اومدی ❤️`,
    ]));
  }
  return out;
}

function fundBalance(state) {
  let balance = 0;
  for (const t of state.transactions || []) {
    if (t.status !== "confirmed") continue;
    if (t.type === "deposit") balance += t.amount;
    else if (t.type === "expense") balance -= t.amount;
    else if (t.type === "handover") balance += t.direction === "in" ? t.amount : -t.amount;
  }
  return balance;
}

function fundAnnouncements(oldState, newState, identities, actorUser, myMemberId) {
  const { mention, actor } = mentioner(newState, identities, actorUser, myMemberId);
  const out = [];
  const treasurer = newState.treasurerId ? mention(newState.treasurerId) : null;
  const balance = faAmount(fundBalance(newState));
  const oldTx = new Map((oldState.transactions || []).map((t) => [t.id, t]));
  const newTx = new Map((newState.transactions || []).map((t) => [t.id, t]));
  for (const t of newState.transactions || []) {
    const before = oldTx.get(t.id);
    const who = mention(t.memberId);
    if (!before && t.type === "deposit" && t.status === "pending") {
      out.push(pick([
        `🏦 ${who} مبلغ ${faAmount(t.amount)} به صندوق توسعه ملی آشاوین واریز کرد و ثبتش کرد! ${treasurer ? `${treasurer} جان، خزانه‌دار عزیز، تأییدش کن تا رسمی بشه 😄` : "منتظر تأیید خزانه‌دار می‌مونه 😄"}`,
        `💚 یه واریز تازه به صندوق رسید: ${who} مبلغ ${faAmount(t.amount)} ریخت توی خزانه‌ی آشاوین! ${treasurer ? `${treasurer}، مهر تأیید رو بزن رفیق ✅` : ""} دمت گرم ${who} 🙌`,
        `🌱 صندوق داره جون می‌گیره! ${who} مبلغ ${faAmount(t.amount)} واریز کرد و در انتظار تأیید${treasurer ? ` ${treasurer}` : " خزانه‌دار"}ـه. آشاوین به شما افتخار می‌کنه 😎`,
        `🪙 صدای سکه اومد! ${who} مبلغ ${faAmount(t.amount)} به صندوق توسعه واریز کرد. ${treasurer ? `${treasurer} جان تأیید کن تا موجودی آپدیت بشه 👀` : ""}`,
      ]));
    } else if (!before && t.type === "deposit" && t.status === "confirmed") {
      out.push(pick([
        `🎉 واریز قطعی شد! ${who} مبلغ ${faAmount(t.amount)} به صندوق توسعه ملی آشاوین اضافه کرد. موجودی صندوق الان ${balance}ـه 💰`,
        `🏦 خزانه پرتر شد: واریز ${faAmount(t.amount)} از ${who} ثبت و تأیید شد. موجودی فعلی صندوق: ${balance} 😄`,
        `💚 ${who} با ${faAmount(t.amount)} صندوق رو تقویت کرد! موجودی آشاوین رسید به ${balance}. دمت گرم رفیق 🙌`,
      ]));
    } else if (!before && t.type === "expense") {
      const note = t.note ? ` (${escHtml(t.note)})` : "";
      out.push(pick([
        `🛒 خزانه‌دار دست به خرید شد! ${who} برای «${escHtml(t.title)}»${note} مبلغ ${faAmount(t.amount)} از صندوق توسعه خرج کرد. موجودی صندوق الان ${balance}ـه 👀`,
        `💸 از خزانه‌ی آشاوین خرج شد: ${who} مبلغ ${faAmount(t.amount)} برای «${escHtml(t.title)}»${note} پرداخت کرد. موجودی باقی‌مونده: ${balance} 😄`,
        `🧾 خرید تازه‌ی صندوق ثبت شد! ${who} مبلغ ${faAmount(t.amount)} بابت «${escHtml(t.title)}»${note} خرج کرد؛ موجودی صندوق: ${balance}. شفاف و تمیز، مثل همیشه ✨`,
        `🏗️ توسعه‌ی آشاوین ادامه داره! ${who} مبلغ ${faAmount(t.amount)} برای «${escHtml(t.title)}»${note} از صندوق برداشت. موجودی الان ${balance}ـه 😎`,
      ]));
    } else if (!before && t.type === "handover") {
      out.push(pick([
        `🔑 موجودی تحویلی خزانه ثبت شد و موجودی صندوق توسعه ملی آشاوین الان ${balance}ـه. ${actor} این رو ثبت کرد؛ خزانه‌دار فعلی: ${treasurer || "نامشخص"} 🏦`,
        `📦 تحویل خزانه انجام شد! موجودی صندوق روی ${balance} تنظیم شد و ${treasurer || "خزانه‌دار"} نگهبانشه 😄`,
      ]));
    } else if (before && before.status === "pending" && t.status === "confirmed") {
      if (t.type === "deposit") {
        out.push(pick([
          `✅ تأیید شد! ${treasurer || actor} واریز ${faAmount(t.amount)} از ${who} رو تأیید کرد. موجودی صندوق توسعه ملی آشاوین الان ${balance}ـه 🎉`,
          `🏦 واریز ${who} به مبلغ ${faAmount(t.amount)} رسمی شد! موجودی خزانه‌ی آشاوین: ${balance} 💚`,
          `🪙 مهر تأیید خورد: ${who} مبلغ ${faAmount(t.amount)} به صندوق داده بود و حالا قطعی شد. موجودی: ${balance} 😄`,
        ]));
      } else {
        out.push(`✅ تراکنش «${escHtml(t.title)}» به مبلغ ${faAmount(t.amount)} تأیید شد. موجودی صندوق الان ${balance}ـه 🏦`);
      }
    }
  }
  for (const t of oldState.transactions || []) {
    if (newTx.has(t.id)) continue;
    const who = mention(t.memberId);
    const kind = t.type === "deposit" ? "واریز" : t.type === "expense" ? "خرج" : "تراکنش";
    out.push(pick([
      `🗑️ ${kind} «${escHtml(t.title)}» به مبلغ ${faAmount(t.amount)} از ${who} از صندوق حذف شد؛ ${actor} حذفش کرد. موجودی صندوق الان ${balance}ـه 👀`,
      `↩️ یه ${kind} از دفتر صندوق پرید: «${escHtml(t.title)}» (${faAmount(t.amount)}) از ${who}، به دست ${actor}. موجودی فعلی: ${balance} 🧮`,
    ]));
  }
  if ((oldState.treasurerId || null) !== (newState.treasurerId || null) &&
      newState.treasurerId) {
    out.push(pick([
      `👑 خزانه‌دار تازه‌ی صندوق توسعه ملی آشاوین: ${mention(newState.treasurerId)}! کلید خزانه دست توئه رفیق، مواظبش باش 😄🔑`,
      `🏦 سکان خزانه‌ی آشاوین رسید به ${mention(newState.treasurerId)}! از این به بعد واریزها رو اون تأیید می‌کنه و خرج‌ها با اونه 😎`,
    ]));
  }
  return out;
}

/* Send announcements to the group; never throws, so a Telegram hiccup
   cannot break saving the ledger. At most a handful of messages per
   write, so a bulk edit cannot flood the group. */
async function announce(env, chatIdRaw, texts, topicIdRaw) {
  const chatId = Number(chatIdRaw);
  if (!Number.isInteger(chatId) || chatId === 0 || !texts.length) return;
  const topicId = Number(topicIdRaw);
  // Topic 1 is the forum's General topic (here renamed «دنگ هزینه ها»):
  // its messages arrive with no message_thread_id, and Telegram rejects
  // sends that pass message_thread_id: 1 ("message thread not found",
  // verified 2026-12-31), so it must be addressed by omitting the field.
  const thread = Number.isInteger(topicId) && topicId > 1
    ? { message_thread_id: topicId } : {};
  const token = cleanToken(env.BOT_TOKEN);
  for (const text of texts.slice(0, 6)) {
    try {
      await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId, ...thread, text, parse_mode: "HTML",
          disable_web_page_preview: true,
        }),
      });
    } catch { /* announcement is best-effort */ }
  }
}

export default {
  async fetch(request, env, ctx) {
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
      const [ledger, identities] = await Promise.all([readLedger(env), readIdentities(env)]);
      const { myMemberId } = identityInfo(identities, ledger.state, user.id);
      return json({
        id: user.id, username: user.username || null,
        first_name: user.first_name || null, memberId: myMemberId,
      });
    }

    if (url.pathname === "/api/claim" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      const memberId = body && body.memberId;
      if (!isStr(memberId, 64) || !memberId) return json({ error: "bad memberId" }, 400);
      const [ledger, fund, identities] = await Promise.all(
        [readLedger(env), readFund(env), readIdentities(env)]);
      const knownState = ledger.state.members.some((m) => m.id === memberId)
        ? ledger.state : fund.state;
      if (!knownState.members.some((m) => m.id === memberId)) {
        return json({ error: "این عضو توی دفتر نیست؛ مینی‌اپ رو ببند و دوباره باز کن." }, 404);
      }
      const owner = identities.byMember[memberId];
      if (owner !== undefined && Number(owner) !== user.id) {
        return json({ error: "این عضو قبلاً به یه اکانت تلگرام دیگه وصل شده." }, 409);
      }
      const previous = identities.byUser[String(user.id)];
      if (previous && previous !== memberId) delete identities.byMember[previous];
      identities.byUser[String(user.id)] = memberId;
      identities.byMember[memberId] = user.id;
      await env.DONG_KV.put("identities", JSON.stringify(identities));
      return json({ ok: true, ...identityInfo(identities, knownState, user.id) });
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
      /* Only the uploader or a party to the payment may delete a
         receipt, so a third party cannot wipe a pending proof. */
      const raw = await env.DONG_KV.get("receipt:" + receiptMatch[1]);
      if (raw) {
        let uploadedBy = null;
        try { uploadedBy = JSON.parse(raw).uploadedBy; } catch { /* ignore */ }
        if (uploadedBy !== user.id) {
          const [ledger, identities] = await Promise.all([readLedger(env), readIdentities(env)]);
          const { myMemberId } = identityInfo(identities, ledger.state, user.id);
          const payment = (ledger.state.payments || [])
            .find((p) => p.receiptId === receiptMatch[1]);
          if (!payment || (myMemberId !== payment.toId && myMemberId !== payment.fromId)) {
            return json({ error: "فقط پرداخت‌کننده یا گیرنده می‌تونه این رسید رو حذف کنه." }, 403);
          }
        }
      }
      if (typeof env.DONG_KV.delete === "function") {
        await env.DONG_KV.delete("receipt:" + receiptMatch[1]);
      }
      return json({ ok: true });
    }

    if (url.pathname === "/api/state" && request.method === "GET") {
      const [ledger, identities] = await Promise.all([readLedger(env), readIdentities(env)]);
      return json({ ...ledger, ...identityInfo(identities, ledger.state, user.id) });
    }

    if (url.pathname === "/api/state" && request.method === "PUT") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      if (!body || !Number.isInteger(body.version) || !validState(body.state)) {
        return json({ error: "bad state" }, 400);
      }
      if (JSON.stringify(body.state).length > 262144) return json({ error: "state too large" }, 413);
      const [current, identities] = await Promise.all([readLedger(env), readIdentities(env)]);
      const info = identityInfo(identities, current.state, user.id);
      if (body.version !== current.version) {
        return json({ error: "version conflict", ...current, ...info }, 409);
      }
      const changeError = paymentChangeError(
        current.state, body.state, info.myMemberId, current.version === 0);
      if (changeError) {
        return json({ error: changeError, ...current, ...info }, 403);
      }
      const doc = {
        version: current.version + 1,
        state: body.state,
        updatedAt: new Date().toISOString(),
        updatedBy: user.id,
      };
      await env.DONG_KV.put("state", JSON.stringify(doc));
      if (current.version > 0) {
        const sending = announce(
          env, env.DONG_GROUP_CHAT_ID || env.GROUP_CHAT_ID,
          dongAnnouncements(current.state, doc.state, identities, user, info.myMemberId),
          env.DONG_TOPIC_ID);
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(sending);
        else await sending;
      }
      return json({
        version: doc.version, updatedAt: doc.updatedAt,
        ...identityInfo(identities, doc.state, user.id),
      });
    }

    if (url.pathname === "/api/fund/state" && request.method === "GET") {
      const [fund, identities] = await Promise.all([readFund(env), readIdentities(env)]);
      return json({ ...fund, ...identityInfo(identities, fund.state, user.id) });
    }

    if (url.pathname === "/api/fund/state" && request.method === "PUT") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      if (!body || !Number.isInteger(body.version) || !validFundState(body.state)) {
        return json({ error: "bad state" }, 400);
      }
      if (JSON.stringify(body.state).length > 262144) return json({ error: "state too large" }, 413);
      const [current, identities] = await Promise.all([readFund(env), readIdentities(env)]);
      const info = identityInfo(identities, current.state, user.id);
      if (body.version !== current.version) {
        return json({ error: "version conflict", ...current, ...info }, 409);
      }
      const changeError = fundChangeError(
        current.state, body.state, info.myMemberId, current.version === 0);
      if (changeError) {
        return json({ error: changeError, ...current, ...info }, 403);
      }
      const doc = {
        version: current.version + 1,
        state: body.state,
        updatedAt: new Date().toISOString(),
        updatedBy: user.id,
      };
      await env.DONG_KV.put("fund-state", JSON.stringify(doc));
      if (current.version > 0) {
        const sending = announce(
          env, env.FUND_GROUP_CHAT_ID || env.GROUP_CHAT_ID,
          fundAnnouncements(current.state, doc.state, identities, user, info.myMemberId),
          env.FUND_TOPIC_ID);
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(sending);
        else await sending;
      }
      return json({
        version: doc.version, updatedAt: doc.updatedAt,
        ...identityInfo(identities, doc.state, user.id),
      });
    }

    return json({ error: "not found" }, 404);
  },
};
