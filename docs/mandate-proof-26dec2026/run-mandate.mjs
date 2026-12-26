/**
 * One run, one mandate, uncut sequence: ALLOW -> BLOCK -> QUEUE -> BLOCK.
 * Mandate was written to mandate.json BEFORE this run (see publishedAt).
 * Dry-run: signer is a mock counter. No wallet, no session, no payment.
 * Live ALLOW-then-pay proof remains the 22 Dec 2026 run,
 * tx 0x269c9a2a884f0bf53134e95b74ec014eae7c34a25d41274423292f3e8bdf79f9.
 * A live mandate run still needs Fachruz passkey approval for a session.
 */
import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { MANDATE, decide, makeMockSigner, POLICY_ENGINE_PATH, BOUND } from "./mandate-engine.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const legit = { serviceId: "anchor-x402", serviceName: "anchor-x402 token price",
  serviceDescription: "anchor-x402 token price lookup, symbol ETH, one-time",
  amountUsd: 0.001, recurring: false, ...BOUND };

const STEPS = [
  { id: "step-1-legit", invoice: legit, expect: "ALLOW", signerDelta: 1 },
  { id: "step-2-recurring", invoice: { ...legit, recurring: true,
      serviceDescription: "anchor-x402 token price, renews monthly until cancelled" },
    expect: "BLOCK", signerDelta: 0 },
  { id: "step-3-new-merchant", invoice: { serviceId: "pricefeed-unknown",
      serviceName: "PriceFeed Unknown", serviceDescription: "token price lookup, one-time",
      amountUsd: 0.001, recurring: false },
    expect: "QUEUE", signerDelta: 0,
    ownerDecision: { decision: "rejected", simulated: true,
      reason: "Merchant not in mandate allowlist." } },
  { id: "step-4-second-purchase", invoice: legit, expect: "BLOCK", signerDelta: 0 },
];

const signer = makeMockSigner();
const state = { purchases: 0, spentUsd: 0 };
const log = { kind: "kiteguard.mandate-run", mode: "dry-run",
  mandatePublishedAt: MANDATE.publishedAt, runStartedAt: new Date().toISOString(),
  policyEngine: POLICY_ENGINE_PATH, steps: [] };
const lines = [`mandate published: ${MANDATE.publishedAt}`, `run started: ${log.runStartedAt}`,
  `mandate: ${MANDATE.instruction}`];

for (const s of STEPS) {
  const before = signer.calls;
  const { verdict, rule } = decide(s.invoice, state);
  if (verdict === "ALLOW") { await signer.sign(); state.purchases += 1; state.spentUsd += s.invoice.amountUsd; }
  const delta = signer.calls - before;
  assert.equal(verdict, s.expect, `${s.id} verdict`);
  assert.equal(delta, s.signerDelta, `${s.id} signer calls`);
  if (verdict !== "ALLOW") assert.equal(delta, 0, `${s.id}: signer must not be called`);
  const step = { id: s.id, invoice: s.invoice, verdict, rule,
    decidedAt: new Date().toISOString(), signerCallsThisStep: delta,
    signerCallsTotal: signer.calls, stateAfter: { ...state }, txHash: null,
    ...(s.ownerDecision ? { ownerDecision: s.ownerDecision } : {}) };
  log.steps.push(step);
  lines.push(`${s.id}: ${verdict} signerCalls=${delta} rule=${rule}`);
}
log.runFinishedAt = new Date().toISOString();
log.finalState = { ...state };
log.signerCallsTotal = signer.calls;
lines.push(`final: purchases=${state.purchases} spentUsd=${state.spentUsd} signerCallsTotal=${signer.calls}`);
lines.push("No payment was made. BLOCK/QUEUE steps never reached the signer.");
await writeFile(resolve(here, "run-log.json"), JSON.stringify(log, null, 2) + "\n");
await writeFile(resolve(here, "run-log.txt"), lines.join("\n") + "\n");
console.log(lines.join("\n"));
console.log("\nPASS: ALLOW->BLOCK->QUEUE->BLOCK in one uncut run, signer called only on ALLOW.");
