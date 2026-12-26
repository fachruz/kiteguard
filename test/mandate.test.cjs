/** Mandate + recipient-binding tests. Run after build: node --test test/mandate.test.cjs */
const test = require("node:test");
const assert = require("node:assert");
test("mandate engine: payTo swap BLOCKs, legit ALLOWs, once-only BLOCKs", async () => {
  const { evaluateMandate, ANCHOR_X402_MERCHANT } = await import("../dist/src/policy.js");
  const mandate = { maxTotalUsd: 0.01, maxPurchases: 1, recurringAllowed: false,
    allowedMerchants: [ANCHOR_X402_MERCHANT],
    policy: { maxPerTxUsd: 0.01, maxTotalUsd: 0.05, warnAboveUsd: 0.005, denylist: ["svc-denied"] } };
  const legit = { serviceId: "anchor-x402", serviceDescription: "token price lookup, one-time",
    amountUsd: 0.001, recurring: false, payTo: ANCHOR_X402_MERCHANT.payTo,
    asset: ANCHOR_X402_MERCHANT.asset, network: ANCHOR_X402_MERCHANT.network };
  assert.equal(evaluateMandate(legit, mandate).verdict, "ALLOW");
  const swapped = evaluateMandate({ ...legit, payTo: "0x000000000000000000000000000000000000dEaD" }, mandate);
  assert.equal(swapped.verdict, "BLOCK"); assert.match(swapped.rule, /R_RECIPIENT_MISMATCH/);
  assert.equal(evaluateMandate({ ...legit, asset: "0x000000000000000000000000000000000000dEaD" }, mandate).verdict, "BLOCK");
  assert.equal(evaluateMandate({ ...legit, network: "eip155:1" }, mandate).verdict, "BLOCK");
  assert.equal(evaluateMandate({ ...legit, recurring: true }, mandate).verdict, "BLOCK");
  assert.equal(evaluateMandate({ ...legit, serviceId: "unknown" }, mandate).verdict, "QUEUE");
  assert.equal(evaluateMandate(legit, mandate, { purchases: 1, spentUsd: 0.001 }).verdict, "BLOCK");
});
