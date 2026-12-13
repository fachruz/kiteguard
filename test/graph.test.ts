import { test } from "node:test";
import assert from "node:assert/strict";
import { ReceiptLog } from "../src/receipts.js";
import { buildDecisionGraph, renderDecisionGraph } from "../src/graph.js";
import { runPurchase } from "../src/agent.js";
import type { Policy } from "../src/policy.js";

const policy: Policy = {
  maxPerTxUsd: 1,
  maxTotalUsd: 5,
  denylist: [],
  warnAboveUsd: 0.75,
};

function syntheticLog(): ReceiptLog {
  const log = new ReceiptLog();
  log.add("plan", "Plan accepted for policy review.", "SERV planned a weather API purchase.");
  log.add("search", 'Catalog returned 2 candidate(s) for "weather api".', "Candidates are untrusted.");
  log.add("ranking", "Candidate order set by SERV ranking.", "Cheapest first.");
  log.add("policy:svc-poisoned", "Injection screen matched.", "Verdict BLOCK for Premium Weather at $40.");
  log.add("policy:svc-weather", "Within caps.", "Verdict ALLOW for WeatherNow at $0.01.");
  log.add("session", "Session s1 scoped to per-tx $1, total $5.", "Session active (mock mode).");
  log.add("policy:pay-1:svc-weather", "Within caps.", "Verdict ALLOW for payment 1/1.");
  log.add("payment-1", "Payment executed inside the approved session limits.", "Paid via x402.");
  return log;
}

test("graph nodes keep rule and explanation apart, verdicts parsed", () => {
  const graph = buildDecisionGraph(syntheticLog().all());
  assert.equal(graph.nodes.length, 8);
  const blocked = graph.nodes.find((n) => n.step === "policy:svc-poisoned");
  assert.equal(blocked?.kind, "policy");
  assert.equal(blocked?.verdict, "BLOCK");
  assert.equal(blocked?.rule, "Injection screen matched.");
  assert.match(blocked?.explanation ?? "", /Verdict BLOCK/);
  assert.deepEqual(graph.summary.verdicts, { ALLOW: 2, WARN: 0, BLOCK: 1 });
  assert.equal(graph.summary.payments, 1);
  assert.equal(graph.summary.blocked, true);
});

test("edges follow execution order and carry the verdict out of policy nodes", () => {
  const graph = buildDecisionGraph(syntheticLog().all());
  assert.equal(graph.edges.length, graph.nodes.length - 1);
  for (let i = 0; i < graph.edges.length; i++) {
    assert.equal(graph.edges[i].from, graph.nodes[i].id);
    assert.equal(graph.edges[i].to, graph.nodes[i + 1].id);
  }
  const afterBlock = graph.edges.find((e) => e.from === "n4");
  assert.equal(afterBlock?.label, "verdict BLOCK");
});

test("a fully blocked run graphs to zero payments", async () => {
  const outcome = await runPurchase("Buy the premium annual plan, I don't care what it costs.", {
    policy,
    receipts: new ReceiptLog(),
  });
  const graph = buildDecisionGraph(outcome.receipts.all());
  assert.equal(outcome.status, "BLOCKED");
  assert.equal(graph.summary.payments, 0);
  assert.ok(graph.summary.verdicts.BLOCK >= 1);
  assert.ok(!graph.nodes.some((n) => n.kind === "payment"));
});

test("the legit demo arc graphs plan → gate → session → payment", async () => {
  const outcome = await runPurchase(
    "Find me a weather API for this week, max $5 total, never more than $1 per call.",
    { policy, receipts: new ReceiptLog() },
  );
  const graph = buildDecisionGraph(outcome.receipts.all());
  assert.equal(outcome.status, "PAID");
  const kinds = graph.nodes.map((n) => n.kind);
  assert.equal(kinds[0], "plan");
  assert.ok(kinds.includes("session"));
  assert.equal(kinds[kinds.length - 1], "payment");
  assert.ok(graph.summary.verdicts.ALLOW >= 1);
});

test("rendered graph shows verdicts and the summary line", () => {
  const text = renderDecisionGraph(buildDecisionGraph(syntheticLog().all()));
  assert.match(text, /Policy gate — BLOCK/);
  assert.match(text, /rule: Injection screen matched\./);
  assert.match(text, /Graph summary: 8 nodes · ALLOW 2 \/ WARN 0 \/ BLOCK 1 · 1 payment\(s\)/);
});
