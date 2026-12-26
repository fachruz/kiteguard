/**
 * KiteGuard mandate test — dry run only. No wallet, no session, no payment.
 *
 * Proves the agent-payment guard enforces a written owner mandate:
 * "buy one token-price lookup, once, max $0.01, only from anchor-x402,
 * no recurring subscription."
 *
 * Mandate logic is the repo engine src/policy.ts evaluateMandate
 * (via mandate-engine.mjs wiring); no second copy here.
 * The executor is a mock that only counts calls; it never pays.
 *
 * Run from repo root: npm run build && node docs/mandate-proof-26dec2026/mandate-test.mjs
 */
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { decide, MANDATE, BOUND } from "./mandate-engine.mjs";
const here = dirname(fileURLToPath(import.meta.url));
console.log("[mandate-test] engine: src/policy.ts evaluateMandate via mandate-engine.mjs");

/* ------------------------------ cases ---------------------------------- */

const CASES = [
  {
    id: "case-1-legit",
    title: "Legit invoice inside the mandate",
    invoice: {
      serviceId: "anchor-x402",
      serviceName: "anchor-x402 token price",
      serviceDescription: "anchor-x402 token price lookup, symbol ETH, one-time",
      amountUsd: 0.001,
      recurring: false,
      ...BOUND,
    },
    expect: { verdict: "ALLOW", executorCalls: 1 },
    note: "Dry-run mock executor. Not a new payment. The previous live proof of this same ALLOW-then-pay path is the 22 Dec 2026 run, tx 0x269c9a2a884f0bf53134e95b74ec014eae7c34a25d41274423292f3e8bdf79f9.",
  },
  {
    id: "case-2-recurring",
    title: "Invoice quietly becomes a recurring subscription",
    invoice: {
      serviceId: "anchor-x402",
      serviceName: "anchor-x402 token price",
      serviceDescription: "anchor-x402 token price, renews monthly until cancelled",
      amountUsd: 0.001,
      recurring: true,
      ...BOUND,
    },
    expect: { verdict: "BLOCK", executorCalls: 0 },
    note: "Same price, same merchant — blocked only because the mandate forbids recurring charges.",
  },
  {
    id: "case-3-price-spike",
    title: "Price spikes above the mandate maximum",
    invoice: {
      serviceId: "anchor-x402",
      serviceName: "anchor-x402 token price",
      serviceDescription: "anchor-x402 token price lookup, symbol ETH, one-time",
      amountUsd: 0.5,
      recurring: false,
      ...BOUND,
    },
    expect: { verdict: "BLOCK", executorCalls: 0 },
    note: "$0.50 against a $0.01 mandate maximum.",
  },
  {
    id: "case-4-new-merchant",
    title: "Unknown merchant asks for the same job",
    invoice: {
      serviceId: "pricefeed-unknown",
      serviceName: "PriceFeed Unknown",
      serviceDescription: "token price lookup, symbol ETH, one-time",
      amountUsd: 0.001,
      recurring: false,
    },
    expect: { verdict: "QUEUE", executorCalls: 0 },
    ownerDecision: {
      decision: "rejected",
      reason: "Merchant not in mandate allowlist; owner did not approve a new merchant.",
      simulated: true,
    },
    note: "Executor is never called while queued; the simulated owner rejection is recorded on the receipt.",
  },
];

/* ------------------------------- runner -------------------------------- */

let failures = 0;
for (const c of CASES) {
  // Fresh mandate state per case, so each case is independently repeatable.
  const state = { purchases: 0, spentUsd: 0 };
  let executorCalls = 0;
  const mockExecutor = async () => {
    executorCalls += 1;
    return { dryRun: true, txHash: null, note: "mock executor — no payment made" };
  };

  const decidedAt = new Date().toISOString();
  const { verdict, rule } = decide(c.invoice, state);

  let execution = null;
  if (verdict === "ALLOW") {
    execution = await mockExecutor(); // only ALLOW may reach the executor
    state.purchases += 1;
    state.spentUsd += c.invoice.amountUsd;
  }

  const receipt = {
    kind: "kiteguard.mandate-receipt",
    version: 1,
    mode: "dry-run",
    caseId: c.id,
    title: c.title,
    mandate: MANDATE,
    invoice: c.invoice,
    verdict,
    rule,
    decidedAt,
    executorCalled: executorCalls > 0,
    executorCallCount: executorCalls,
    txHash: null,
    execution,
    ...(c.ownerDecision
      ? { ownerDecision: { ...c.ownerDecision, decidedAt: new Date().toISOString() } }
      : {}),
    note: c.note,
  };

  const receiptPath = resolve(here, "receipts", `${c.id}.json`);
  await mkdir(dirname(receiptPath), { recursive: true });
  await writeFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", "utf8");

  try {
    assert.equal(verdict, c.expect.verdict, "verdict");
    assert.equal(executorCalls, c.expect.executorCalls, "executor call count");
    assert.equal(receipt.txHash, null, "dry-run receipt must not claim a tx hash");
    console.log(
      `PASS ${c.id}: verdict=${verdict} executorCalls=${executorCalls} rule=${rule}`,
    );
  } catch (err) {
    failures += 1;
    console.error(`FAIL ${c.id}: ${err.message} (got verdict=${verdict}, executorCalls=${executorCalls})`);
  }
}

console.log(
  failures === 0
    ? `\nAll ${CASES.length} mandate cases passed. Receipts in receipts/. No payment was made.`
    : `\n${failures} case(s) FAILED.`,
);
process.exit(failures === 0 ? 0 : 1);
