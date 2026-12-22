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
 * recomputed head must not verify. Package metadata fields
 * (kind/version/preparedAt/delivery/note) are UNSEALED: they are
 * not hashed, editing the note does not change the verdict, and
 * the output labels them unsealedMetadata so a "swap confirmed"
 * note can never borrow the seal's authority. Unknown fields
 * anywhere — including __proto__ at any level (round 5: the strict
 * parser builds null-prototype objects, so __proto__ is an ordinary
 * visible key that the unknown-field check rejects, never a
 * prototype assignment) —
 * including top-level package fields (a fake txHash or a "swap
 * confirmed" note must not ride along, round 4) — duplicate JSON
 * keys anywhere in the package file, and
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

function nullMap(obj) {
  const m = Object.create(null);
  Object.keys(obj).forEach((k) => { m[k] = obj[k]; });
  return m;
}
const hasOwn = Object.prototype.hasOwnProperty;
const VERDICTS = nullMap({ BLOCK: 1, QUEUE: 1, WARN: 1, ALLOW: 1 });
const ACTIONS = nullMap({ blocked: 1, override: 1, continue: 1, reject: 1, paid: 1 });

/* Normalize one receipt (flat export or wrapped graph input) to the
 * canonical entry, or return null if malformed. Strict: unknown
 * fields anywhere are rejected (an added txHash/value must not ride
 * along unhashed), and wrapper/data conflicts are rejected (a
 * top-level BLOCK over data.verdict QUEUE must not verify). */
const FLAT_KEYS = nullMap({ verdict: 1, action: 1, override: 1, rule: 1,
  policyVersion: 1, timestamp: 1, origin: 1, spender: 1, method: 1 });
const WRAPPED_KEYS = nullMap({ ts: 1, step: 1, rule: 1, explanation: 1, data: 1 });
const DATA_KEYS = nullMap({ action: 1, method: 1, origin: 1, override: 1,
  policyVersion: 1, spender: 1, verdict: 1, rule: 1, timestamp: 1 });
function onlyKeys(obj, allowed) {
  return Object.keys(obj).every((k) =>
    k !== "__proto__" && k !== "constructor" && k !== "prototype" &&
    hasOwn.call(allowed, k) && allowed[k] === 1);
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
  if (!hasOwn.call(VERDICTS, verdict) || !hasOwn.call(ACTIONS, action)) return null;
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


/* Strict package parsing (round 4): unknown top-level fields and
 * duplicate JSON keys are rejected, not ignored. JSON.parse alone
 * silently keeps the last duplicate key, so the file is parsed by
 * this small strict parser that fails on any repeated key. */
const PACKAGE_KEYS = nullMap({
  kind: 1, version: 1, preparedAt: 1, delivery: 1, note: 1, receipts: 1,
});
function parseJsonStrict(text) {
  let i = 0;
  const fail = () => { throw new Error("invalid-json"); };
  function ws() { while (i < text.length && " \t\n\r".includes(text[i])) i++; }
  function parseString() {
    if (text[i] !== '"') fail();
    let j = i + 1;
    while (j < text.length) {
      if (text[j] === "\\") { j += 2; continue; }
      if (text[j] === '"') break;
      j++;
    }
    if (j >= text.length) fail();
    const raw = text.slice(i, j + 1);
    i = j + 1;
    return JSON.parse(raw);
  }
  function parseValue() {
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const obj = Object.create(null); /* __proto__ stays a visible key (round 5) */
      const seen = new Set();
      ws();
      if (text[i] === "}") { i++; return obj; }
      for (;;) {
        ws();
        const key = parseString();
        if (seen.has(key)) throw new Error("duplicate-json-key:" + key);
        seen.add(key);
        ws();
        if (text[i] !== ":") fail();
        i++;
        obj[key] = parseValue();
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return obj; }
        fail();
      }
    }
    if (c === "[") {
      i++;
      const arr = [];
      ws();
      if (text[i] === "]") { i++; return arr; }
      for (;;) {
        arr.push(parseValue());
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return arr; }
        fail();
      }
    }
    if (c === '"') return parseString();
    const rest = text.slice(i);
    const m = rest.match(/^(true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/);
    if (!m) fail();
    i += m[0].length;
    return JSON.parse(m[0]);
  }
  const value = parseValue();
  ws();
  if (i !== text.length) fail();
  return value;
}
/* Returns { receipts } or { error } for a parsed package value. */
function packageReceipts(input) {
  if (Array.isArray(input)) return { receipts: input };
  if (!input || typeof input !== "object") return { error: "bad-package" };
  const unknown = Object.keys(input).filter(
    (k) => k === "__proto__" || k === "constructor" || k === "prototype" ||
           !hasOwn.call(PACKAGE_KEYS, k));
  if (unknown.length) return { error: "unknown-package-field:" + unknown[0] };
  if (!Array.isArray(input.receipts)) return { error: "bad-package" };
  /* Metadata is NOT hashed; surface it labelled unsealed. */
  const unsealedMetadata = {};
  for (const k of ["kind", "version", "preparedAt", "delivery", "note"]) {
    if (input[k] !== undefined) unsealedMetadata[k] = input[k];
  }
  return { receipts: input.receipts, unsealedMetadata };
}
function verifyPackageText(text, expectedHead) {
  let input;
  try { input = parseJsonStrict(text); }
  catch (e) {
    return { verdict: "TAMPERED", headHash: null, receiptCount: 0,
             hashVerificationFailed: true, rule: String(e.message || "invalid-json") };
  }
  const pkg = packageReceipts(input);
  if (pkg.error) {
    return { verdict: "TAMPERED", headHash: null,
             receiptCount: Array.isArray(input && input.receipts)
               ? input.receipts.length : 0,
             hashVerificationFailed: true, rule: pkg.error };
  }
  const out = verifyReceipts(pkg.receipts, expectedHead);
  if (pkg.unsealedMetadata && Object.keys(pkg.unsealedMetadata).length) {
    out.unsealedMetadata = pkg.unsealedMetadata;
    out.unsealedMetadataWarning =
      "package metadata (incl. note) is not hashed and not verified";
  }
  return out;
}

if (require.main === module) {
  const fs = require("node:fs");
  /* Expected head from OUTSIDE the package only (argv). A head
   * inside the package is never a fallback, unknown top-level
   * fields and duplicate JSON keys are rejected. */
  const expectedHead = process.argv[3];
  const out = verifyPackageText(
    fs.readFileSync(process.argv[2], "utf8"), expectedHead);
  console.log(JSON.stringify(out, null, 2));
  if (out.verdict !== "INTACT") process.exitCode = 1;
}

module.exports = { canonicalJson, normalizeReceipt, sealReceipts, verifyReceipts, integrityVerdict, parseJsonStrict, packageReceipts, verifyPackageText };
