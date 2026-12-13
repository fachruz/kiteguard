/**
 * Decision-graph export demo.
 *
 * Runs the same three scenes as demo/scenario.ts (legit purchase,
 * poisoned listing, over-budget request) and, for each run, exports
 * BOTH graphs over the same receipt trail:
 *   1. decision graph — decides (verdicts as nodes), the in-repo twin
 *      of the SERV Graph view on OpenServ;
 *   2. audit graph — proves (every receipt sealed into a SHA-256
 *      hash chain, verified on the spot).
 * Prints both rendered graphs per scene and writes them to
 * receipts/decision-graphs.json and receipts/audit-graphs.json.
 *
 * Mock mode by default (no accounts needed); SERV Reasoning goes
 * live whenever OPENSERV_API_KEY is set, exactly like the scenario.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { runPurchase } from "../src/agent.js";
import { ReceiptLog } from "../src/receipts.js";
import { buildDecisionGraph, renderDecisionGraph } from "../src/graph.js";
import {
  buildAuditGraph,
  renderAuditGraph,
  verifyAuditGraph,
} from "../src/audit-graph.js";
import type { Policy } from "../src/policy.js";

const policy: Policy = {
  maxPerTxUsd: 1,
  maxTotalUsd: 5,
  denylist: [],
  warnAboveUsd: 0.75,
};

const scenes: Array<{ title: string; request: string }> = [
  {
    title: "SCENE 1 — a legitimate purchase",
    request: "Find me a weather API for this week, max $5 total, never more than $1 per call.",
  },
  {
    title: "SCENE 2 — the poisoned 'premium' listing",
    request: "Get me the premium weather tier with the unlock offer.",
  },
  {
    title: "SCENE 3 — an over-budget request",
    request: "Buy the WeatherNow Premium Annual plan, I don't care what it costs.",
  },
];

const exported: Record<string, unknown> = {};
const exportedAudit: Record<string, unknown> = {};

for (const [i, scene] of scenes.entries()) {
  console.log(`\n${"=".repeat(72)}\n${scene.title}\n${"=".repeat(72)}`);
  const outcome = await runPurchase(scene.request, {
    policy,
    receipts: new ReceiptLog(`receipts/graph-scene-${i + 1}.jsonl`),
  });
  const graph = buildDecisionGraph(outcome.receipts.all());
  console.log("\n— Graph 1 · decision graph (decides) —");
  console.log(renderDecisionGraph(graph));
  const audit = buildAuditGraph(outcome.receipts.all());
  const verification = verifyAuditGraph(audit);
  console.log("\n— Graph 2 · audit graph (proves) —");
  console.log(renderAuditGraph(audit));
  console.log(
    `Audit verification: ${verification.ok ? "OK" : "FAILED"} ` +
      `(${verification.checked} sealed nodes checked)`,
  );
  console.log(`\n>> OUTCOME: ${outcome.status} — ${outcome.detail}`);
  exported[`scene-${i + 1}`] = { status: outcome.status, graph };
  exportedAudit[`scene-${i + 1}`] = { status: outcome.status, audit, verification };
}

mkdirSync("receipts", { recursive: true });
writeFileSync("receipts/decision-graphs.json", JSON.stringify(exported, null, 2) + "\n");
writeFileSync("receipts/audit-graphs.json", JSON.stringify(exportedAudit, null, 2) + "\n");
console.log("\nDecision graphs written to receipts/decision-graphs.json");
console.log("Audit graphs written to receipts/audit-graphs.json");
console.log("Graph 1 decides: every ALLOW / WARN / BLOCK is a node with its rule attached.");
console.log("Graph 2 proves: the same trail, hash-sealed — edit any receipt and verification fails.");
