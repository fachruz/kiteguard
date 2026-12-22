/* KiteGuard audit graph v2 — deterministic seal + verification.
 *
 * Graph: "KiteGuard Audit Graph v2 — deterministic receipt seal"
 * (gr_206a5109c0b617fb), every node a SCRIPT. This file is the
 * seal_hash_chain + integrity_verdict logic so anyone can check how
 * the OpenServ run computed its head hash, without trusting the console.
 * NOTE: the platform graph's nodes were saved 22 Dec 2026 with the
 * earlier logic (expected-head check added here afterwards); the
 * platform graph needs a separate update to match this file exactly.
 * The head-hash computation itself is unchanged.
 *
 * Accepted receipt shapes (both normalize to the same entry):
 *   a) extension export, flat: { verdict, action, override, rule,
 *      policyVersion, timestamp, origin, spender, method }
 *   b) graph input, wrapped:   { ts, step, rule, explanation,
 *      data: { action, method, origin, override, policyVersion,
 *              spender, verdict } }
 * Mapping per receipt (chronological order):
 *   entry = { ts, step: "policy:" + method, rule,
 *             explanation: "Verdict " + (verdict === "QUEUE" ? "WARN" : verdict)
 *                          + " " + action,
 *             data: { action, method, origin, override, policyVersion,
 *                     spender, verdict, rule, timestamp: ts } }
 * Hash:   sha256("kiteguard-audit-v1\n" + prevHash + "\n" + canonicalJson(entry))
 *         genesis prevHash = 64 zeros; canonicalJson = keys sorted at
 *         every depth, no whitespace, null kept.
 *
 * Verification REQUIRES an expected head hash published beforehand.
 * Missing/invalid expected head, empty or malformed receipts, or a
 * head mismatch all yield TAMPERED — never INTACT. A first-time seal
 * with no published head proves only that this package hashes to this
 * value; it cannot prove the receipts are authentic (they are unsigned
 * local records, and a page can forge a receipt for its own origin).
 *
 * Run it:  node graphs/audit-v2-seal.cjs <package.json> <expectedHead>
 * The expected head MUST come from outside the package (a published
 * value passed on the command line). A head carried inside the
 * package is never trusted: an edited package with its own
 * recomputed head must not verify. Unknown fields anywhere, and
 * conflicting verdict/rule/timestamp/step/explanation between the
 * wrapper and its data, are rejected as malformed. Receipts are
 * canonicalized into chronological order before sealing, so the
 * order of receipts inside a package is not itself proof; editing
 * a timestamp (or any sealed field) changes the head.
 * Reproduce the 22 Dec 2026 seal from the repo alone:
 *   node graphs/audit-v2-seal.cjs \
 *     graphs/pancakeswap-receipts-22dec2026.json \
 *     ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b
 * must print verdict INTACT and that headHash.
 * Test: node --test test/audit-v2-seal.test.cjs
 */
"use strict";
const crypto = require("node:crypto");

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

const VERDICTS = { BLOCK: 1, QUEUE: 1, WARN: 1, ALLOW: 1 };
const ACTIONS = { blocked: 1, override: 1, continue: 1, reject: 1, paid: 1 };

/* Normalize one receipt (flat export or wrapped graph input) to the
 * canonical entry, or return null if malformed. Strict: unknown
 * fields anywhere are rejected (an added txHash/value must not ride
 * along unhashed), and wrapper/data conflicts are rejected (a
 * top-level BLOCK over data.verdict QUEUE must not verify). */
const FLAT_KEYS = { verdict: 1, action: 1, override: 1, rule: 1,
  policyVersion: 1, timestamp: 1, origin: 1, spender: 1, method: 1 };
const WRAPPED_KEYS = { ts: 1, step: 1, rule: 1, explanation: 1, data: 1 };
const DATA_KEYS = { action: 1, method: 1, origin: 1, override: 1,
  policyVersion: 1, spender: 1, verdict: 1, rule: 1, timestamp: 1 };
function onlyKeys(obj, allowed) {
  return Object.keys(obj).every((k) => allowed[k] === 1);
}
function normalizeReceipt(r) {
  if (!r || typeof r !== "object" || Array.isArray(r)) return null;
  const wrapped = r.data !== undefined;
  let d, ts, rule;
  if (wrapped) {
    if (!onlyKeys(r, WRAPPED_KEYS)) return null;
    d = r.data;
    if (!d || typeof d !== "object" || Array.isArray(d)) return null;
    if (!onlyKeys(d, DATA_KEYS)) return null;
    ts = r.ts; rule = r.rule;
    if (d.timestamp !== undefined && d.timestamp !== ts) return null;
    if (d.rule !== undefined && d.rule !== rule) return null;
    if (r.step !== undefined && r.step !== d.method &&
        r.step !== "policy:" + d.method) return null;
    if (r.explanation !== undefined) {
      const canon = "Verdict " +
        (d.verdict === "QUEUE" ? "WARN" : d.verdict) + " " + d.action;
      const legacy = d.verdict + " " + d.action;
      if (r.explanation !== canon && r.explanation !== legacy) return null;
    }
  } else {
    if (!onlyKeys(r, FLAT_KEYS)) return null;
    d = r; ts = r.timestamp; rule = r.rule;
  }
  const verdict = d.verdict, action = d.action, method = d.method;
  if (typeof ts !== "string" || isNaN(Date.parse(ts))) return null;
  if (typeof rule !== "string" || !/^[A-Za-z0-9_]+$/.test(rule)) return null;
  if (!VERDICTS[verdict] || !ACTIONS[action]) return null;
  if (typeof method !== "string" || !/^[A-Za-z0-9_.]+$/.test(method)) return null;
  if (typeof d.origin !== "string" || !/^https?:\/\/[^\s]+$/.test(d.origin)) return null;
  if (typeof d.override !== "boolean") return null;
  if (typeof d.policyVersion !== "string" || !d.policyVersion) return null;
  if (d.spender !== null && d.spender !== undefined &&
      !/^0x[0-9a-fA-F]{40}$/.test(d.spender)) return null;
  return {
    ts,
    step: "policy:" + method,
    rule,
    explanation: "Verdict " + (verdict === "QUEUE" ? "WARN" : verdict) + " " + action,
    data: {
      action, method, origin: d.origin, override: d.override,
      policyVersion: d.policyVersion, spender: d.spender ?? null, verdict,
      rule, timestamp: ts,
    },
  };
}

function sealReceipts(receipts) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return { shortHashes: [], headHash: null, hashVerificationFailed: true,
             error: "empty-or-not-an-array" };
  }
  const entries = receipts.map(normalizeReceipt);
  if (entries.some((e) => e === null)) {
    return { shortHashes: [], headHash: null, hashVerificationFailed: true,
             error: "malformed-receipt" };
  }
  entries.sort((a, b) => a.ts.localeCompare(b.ts));
  let prevHash = "0".repeat(64);
  const shortHashes = [];
  for (const entry of entries) {
    prevHash = crypto.createHash("sha256")
      .update("kiteguard-audit-v1\n" + prevHash + "\n" + canonicalJson(entry))
      .digest("hex");
    shortHashes.push(prevHash.slice(0, 12));
  }
  return { shortHashes, headHash: prevHash, hashVerificationFailed: false, entries };
}

/* INTACT only when the recomputed head equals a previously published
 * expected head. Anything else is TAMPERED (or VIOLATION when a payment
 * follows a BLOCK with no intervening ALLOW in a verified chain). */
function verifyReceipts(receipts, expectedHead) {
  const seal = sealReceipts(receipts);
  const count = Array.isArray(receipts) ? receipts.length : 0;
  if (typeof expectedHead !== "string" || !/^[0-9a-f]{64}$/.test(expectedHead)) {
    return { verdict: "TAMPERED", headHash: seal.headHash, receiptCount: count,
             hashVerificationFailed: true, rule: "missing_or_invalid_expected_head" };
  }
  if (seal.hashVerificationFailed || seal.headHash !== expectedHead) {
    return { verdict: "TAMPERED", headHash: seal.headHash, receiptCount: count,
             hashVerificationFailed: true, rule: "head_hash_mismatch" };
  }
  let blocked = false;
  for (const e of seal.entries) {
    if (e.data.verdict === "BLOCK") blocked = true;
    if (e.data.verdict === "ALLOW") blocked = false;
    if (blocked && e.data.action === "paid") {
      return { verdict: "VIOLATION", headHash: seal.headHash, receiptCount: count,
               hashVerificationFailed: false, rule: "payment_after_block" };
    }
  }
  return { verdict: "INTACT", headHash: seal.headHash, receiptCount: count,
           hashVerificationFailed: false, rule: "no_integrity_violation" };
}

/* Back-compat name; now requires the expected head too. */
function integrityVerdict(seal, receipts, expectedHead) {
  return verifyReceipts(receipts, expectedHead).verdict;
}

if (require.main === module) {
  const fs = require("node:fs");
  const input = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  const receipts = Array.isArray(input) ? input : input.receipts;
  /* Expected head from OUTSIDE the package only (argv). A head
   * inside the package is never a fallback. */
  const expectedHead = process.argv[3];
  const out = verifyReceipts(receipts, expectedHead);
  console.log(JSON.stringify(out, null, 2));
  if (out.verdict !== "INTACT") process.exitCode = 1;
}

module.exports = { canonicalJson, normalizeReceipt, sealReceipts, verifyReceipts, integrityVerdict };
