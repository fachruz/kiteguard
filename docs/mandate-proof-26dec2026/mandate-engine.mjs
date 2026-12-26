/** Wiring only — no mandate logic lives here.
 * The single implementation is evaluateMandate in src/policy.ts
 * (built to dist/src/policy.js by `npm run build`), the same code
 * agent-pipeline and scripts/shadow.mjs use. This file only loads
 * mandate.json, binds the allowed merchant to its payTo/asset/network
 * via ANCHOR_X402_MERCHANT, and adapts the call shape. */
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateMandate, ANCHOR_X402_MERCHANT } from "../../dist/src/policy.js";

const here = dirname(fileURLToPath(import.meta.url));
const raw = JSON.parse(readFileSync(resolve(here, "mandate.json"), "utf8"));
export const MANDATE = { ...raw, allowedMerchants: [ANCHOR_X402_MERCHANT] };
export const POLICY_ENGINE_PATH = "src/policy.ts evaluateMandate (dist/src/policy.js)";
export function decide(invoice, state = { purchases: 0, spentUsd: 0 }) {
  return evaluateMandate(invoice, MANDATE, state);
}
export function makeMockSigner() {
  const signer = { calls: 0, async sign() { signer.calls += 1; return { dryRun: true, txHash: null }; } };
  return signer;
}

/** Bound payment fields for legit anchor-x402 invoices in proof scripts. */
export const BOUND = { payTo: ANCHOR_X402_MERCHANT.payTo, asset: ANCHOR_X402_MERCHANT.asset, network: ANCHOR_X402_MERCHANT.network };
