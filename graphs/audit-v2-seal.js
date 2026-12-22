/* KiteGuard audit graph v2 — deterministic seal script, as run on OpenServ.
 *
 * Graph: "KiteGuard Audit Graph v2 — deterministic receipt seal"
 * (gr_206a5109c0b617fb), every node a SCRIPT. This file is the
 * seal_hash_chain node logic so anyone can check how the OpenServ run
 * computed its head hash, without trusting the console.
 *
 * Input:  { receipts: [{ ts, step, rule, explanation,
 *                        data: { action, method, origin, override,
 *                                policyVersion, spender, verdict } }] }
 * Mapping per receipt (chronological order):
 *   entry = { ts, step: "policy:" + method, rule,
 *             explanation: "Verdict " + (verdict === "QUEUE" ? "WARN" : verdict)
 *                          + " " + action,
 *             data: { ...data, rule, timestamp: ts } }
 * Hash:   sha256("kiteguard-audit-v1\n" + prevHash + "\n" + canonicalJson(entry))
 *         genesis prevHash = 64 zeros; canonicalJson = keys sorted at
 *         every depth, no whitespace, null kept.
 * Output: { shortHashes, headHash, hashVerificationFailed }
 *
 * Run it:  node graphs/audit-v2-seal.js <package.json>
 * where package.json holds { "receipts": [...] } in the input shape above.
 * The 22 Dec 2026 PancakeSwap package must print headHash
 * ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b.
 * Test: node --test test/audit-v2-seal.test.js
 */
"use strict";
const crypto = require("node:crypto");

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function sealReceipts(receipts) {
  const sorted = [...receipts].sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  let prevHash = "0".repeat(64);
  const shortHashes = [];
  for (const r of sorted) {
    const d = r.data || {};
    const entry = {
      ts: r.ts,
      step: "policy:" + d.method,
      rule: r.rule,
      explanation: "Verdict " + (d.verdict === "QUEUE" ? "WARN" : d.verdict) + " " + d.action,
      data: { ...d, rule: r.rule, timestamp: r.ts },
    };
    prevHash = crypto.createHash("sha256")
      .update("kiteguard-audit-v1\n" + prevHash + "\n" + canonicalJson(entry))
      .digest("hex");
    shortHashes.push(prevHash.slice(0, 12));
  }
  return { shortHashes, headHash: prevHash, hashVerificationFailed: false };
}

function integrityVerdict(seal, receipts) {
  let blocked = false, violation = seal.hashVerificationFailed === true;
  for (const r of receipts) {
    const v = (r.data || {}).verdict;
    if (v === "BLOCK") blocked = true;
    if (v === "ALLOW") blocked = false;
    if (blocked && (r.data || {}).action === "paid") violation = true;
  }
  return violation ? "VIOLATION" : "INTACT";
}

if (require.main === module) {
  const fs = require("node:fs");
  const input = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  const seal = sealReceipts(input.receipts || []);
  console.log(JSON.stringify({
    verdict: integrityVerdict(seal, input.receipts || []),
    headHash: seal.headHash,
    receiptCount: (input.receipts || []).length,
    rule: "no_integrity_violation",
  }, null, 2));
}

module.exports = { canonicalJson, sealReceipts, integrityVerdict };
