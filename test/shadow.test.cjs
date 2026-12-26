/** Shadow mode tests: malformed lines, invoice in log rows, per-day window.
 * Run after build: node --test test/shadow.test.cjs */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

test("malformed JSONL line logged as error, run continues; rows carry invoice", async () => {
  const { loadInvoices, shadowReport, DEFAULT_MANDATE } = await import("../scripts/shadow.mjs");
  const { ANCHOR_X402_MERCHANT } = await import("../dist/src/policy.js");
  const legit = { serviceId: "anchor-x402", amountUsd: 0.001, recurring: false,
    serviceDescription: "token price lookup, one-time",
    payTo: ANCHOR_X402_MERCHANT.payTo, asset: ANCHOR_X402_MERCHANT.asset,
    network: ANCHOR_X402_MERCHANT.network, expected: "ALLOW" };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kg-shadow-"));
  const file = path.join(dir, "invoices.jsonl");
  fs.writeFileSync(file, [JSON.stringify(legit), "{not json!!",
    JSON.stringify({ ...legit, recurring: true, expected: "BLOCK" })].join("\n"));
  const cases = loadInvoices(file);
  assert.equal(cases.length, 3);
  const report = shadowReport(cases, DEFAULT_MANDATE, true);
  assert.equal(report.errors, 1);
  assert.equal(report.rows[1].outcome, "error");
  assert.equal(report.rows[0].verdict, "ALLOW");
  assert.equal(report.rows[2].verdict, "BLOCK");
  assert.deepEqual(report.rows[0].invoice.serviceId, "anchor-x402",
    "log row must carry the full invoice");
});

test("per-day window: second legit next day ALLOWs, same day BLOCKs", async () => {
  const { shadowReport, DEFAULT_MANDATE } = await import("../scripts/shadow.mjs");
  const { ANCHOR_X402_MERCHANT } = await import("../dist/src/policy.js");
  const legit = (at) => ({ serviceId: "anchor-x402", amountUsd: 0.001, recurring: false,
    serviceDescription: "token price lookup, one-time", at,
    payTo: ANCHOR_X402_MERCHANT.payTo, asset: ANCHOR_X402_MERCHANT.asset,
    network: ANCHOR_X402_MERCHANT.network });
  const week = shadowReport([
    { id: "day1", invoice: legit("2026-12-26T10:00:00Z"), expected: "ALLOW" },
    { id: "day1-again", invoice: legit("2026-12-26T11:00:00Z"), expected: "BLOCK" },
    { id: "day2", invoice: legit("2026-12-27T10:00:00Z"), expected: "ALLOW" },
  ], DEFAULT_MANDATE, true);
  assert.deepEqual(week.rows.map((r) => r.verdict), ["ALLOW", "BLOCK", "ALLOW"]);
  assert.equal(week.falseBlocks, 0);
});

test("per-task window: new task ALLOWs, same task BLOCKs, missing taskId BLOCKs", async () => {
  const { evaluateMandate, ANCHOR_X402_MERCHANT } = await import("../dist/src/policy.js");
  const mandate = { maxTotalUsd: 0.01, maxPurchases: 1, window: "per-task",
    recurringAllowed: false, allowedMerchants: [ANCHOR_X402_MERCHANT],
    policy: { maxPerTxUsd: 0.01, maxTotalUsd: 0.05, warnAboveUsd: 0.005, denylist: [] } };
  const legit = (taskId) => ({ serviceId: "anchor-x402", amountUsd: 0.001, recurring: false,
    taskId, payTo: ANCHOR_X402_MERCHANT.payTo, asset: ANCHOR_X402_MERCHANT.asset,
    network: ANCHOR_X402_MERCHANT.network });
  const state = { purchases: 1, spentUsd: 0.001,
    history: [{ serviceId: "anchor-x402", amountUsd: 0.001, at: "2026-12-26T10:00:00Z", taskId: "task-a" }] };
  assert.equal(evaluateMandate(legit("task-a"), mandate, state).verdict, "BLOCK");
  assert.equal(evaluateMandate(legit("task-b"), mandate, state).verdict, "ALLOW");
  assert.equal(evaluateMandate(legit(undefined), mandate, state).verdict, "BLOCK");
});

test("per-day window is real UTC: same moment in +07:00 BLOCKs; invalid timestamp BLOCKs", async () => {
  const { shadowReport, DEFAULT_MANDATE } = await import("../scripts/shadow.mjs");
  const { ANCHOR_X402_MERCHANT } = await import("../dist/src/policy.js");
  const legit = (at) => ({ serviceId: "anchor-x402", amountUsd: 0.001, recurring: false,
    serviceDescription: "token price lookup, one-time", at,
    payTo: ANCHOR_X402_MERCHANT.payTo, asset: ANCHOR_X402_MERCHANT.asset,
    network: ANCHOR_X402_MERCHANT.network });
  const report = shadowReport([
    { id: "utc", invoice: legit("2026-12-27T23:00:00Z"), expected: "ALLOW" },
    { id: "same-moment-plus7", invoice: legit("2026-12-28T06:00:00+07:00"), expected: "BLOCK" },
    { id: "invalid-ts", invoice: legit("not-a-timestamp"), expected: "BLOCK" },
  ], DEFAULT_MANDATE, true);
  assert.deepEqual(report.rows.map((r) => r.verdict), ["ALLOW", "BLOCK", "BLOCK"]);
  assert.match(report.rows[2].rule, /R_INPUT_TIMESTAMP/);
});
