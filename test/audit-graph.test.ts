import { test } from "node:test";
import assert from "node:assert/strict";
import { ReceiptLog, type ReceiptEntry } from "../src/receipts.js";
import {
  AUDIT_GENESIS_HASH,
  buildAuditGraph,
  renderAuditGraph,
  verifyAuditGraph,
  verifyReceiptsAgainstAuditGraph,
} from "../src/audit-graph.js";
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
  log.add("policy:svc-poisoned", "Injection screen matched.", "Verdict BLOCK for Premium Weather at $40.");
  log.add("policy:svc-weather", "Within caps.", "Verdict ALLOW for WeatherNow at $0.01.");
  log.add("session", "Session s1 scoped to per-tx $1, total $5.", "Session active (mock mode).");
  log.add("payment-1", "Payment executed inside the approved session limits.", "Paid via x402.");
  return log;
}

test("audit graph seals every receipt into a hash chain", () => {
  const graph = buildAuditGraph(syntheticLog().all());
  assert.equal(graph.nodes.length, 6);
  assert.equal(graph.edges.length, 5);
  assert.equal(graph.nodes[0].prevHash, AUDIT_GENESIS_HASH);
  for (let i = 1; i < graph.nodes.length; i++) {
    assert.equal(graph.nodes[i].prevHash, graph.nodes[i - 1].hash);
    assert.equal(graph.edges[i - 1].from, graph.nodes[i - 1].id);
    assert.equal(graph.edges[i - 1].to, graph.nodes[i].id);
    assert.equal(graph.edges[i - 1].label, "hash-chain");
  }
  assert.deepEqual(graph.summary.verdicts, { ALLOW: 1, WARN: 0, BLOCK: 1 });
  assert.equal(graph.summary.payments, 1);
  assert.equal(graph.summary.headHash, graph.nodes[5].hash);
  assert.match(graph.summary.headHash, /^[0-9a-f]{64}$/);
});

test("an untouched trail verifies, against itself and against its receipts", () => {
  const entries = syntheticLog().all();
  const graph = buildAuditGraph(entries);
  assert.deepEqual(verifyAuditGraph(graph), { ok: true, checked: 6, failures: [] });
  assert.equal(verifyReceiptsAgainstAuditGraph(entries, graph).ok, true);
});

test("editing a sealed receipt breaks verification at that node", () => {
  const entries = syntheticLog().all();
  const graph = buildAuditGraph(entries);
  // Rewrite history: pretend the BLOCK was an ALLOW.
  const tampered: ReceiptEntry[] = entries.map((e) =>
    e.step === "policy:svc-poisoned"
      ? { ...e, rule: "Within caps.", explanation: "Verdict ALLOW for Premium Weather at $40." }
      : e,
  );
  const check = verifyReceiptsAgainstAuditGraph(tampered, graph);
  assert.equal(check.ok, false);
  assert.equal(check.failures[0].nodeId, "a3");
});

test("deleting or reordering receipts is caught", () => {
  const entries = syntheticLog().all();
  const graph = buildAuditGraph(entries);
  const dropped = entries.filter((e) => e.step !== "policy:svc-poisoned");
  assert.equal(verifyReceiptsAgainstAuditGraph(dropped, graph).ok, false);
  const reordered = [...entries];
  [reordered[2], reordered[3]] = [reordered[3], reordered[2]];
  assert.equal(verifyReceiptsAgainstAuditGraph(reordered, graph).ok, false);
});

test("tampering with the graph itself fails its own verification", () => {
  const graph = buildAuditGraph(syntheticLog().all());
  const forged = structuredClone(graph);
  forged.nodes[2].rule = "Within caps.";
  const check = verifyAuditGraph(forged);
  assert.equal(check.ok, false);
  assert.ok(check.failures.some((f) => f.nodeId === "a3"));
});

test("empty trail seals to the genesis head and still verifies", () => {
  const graph = buildAuditGraph([]);
  assert.equal(graph.nodes.length, 0);
  assert.equal(graph.summary.headHash, AUDIT_GENESIS_HASH);
  assert.equal(verifyAuditGraph(graph).ok, true);
});

test("a real blocked run seals and verifies; rendered chain shows the head", async () => {
  const outcome = await runPurchase("Get me the premium weather tier with the unlock offer.", {
    policy,
    receipts: new ReceiptLog(),
  });
  const graph = buildAuditGraph(outcome.receipts.all());
  assert.equal(verifyAuditGraph(graph).ok, true);
  assert.equal(verifyReceiptsAgainstAuditGraph(outcome.receipts.all(), graph).ok, true);
  assert.ok(graph.summary.verdicts.BLOCK >= 1);
  const text = renderAuditGraph(graph);
  assert.match(text, /policy:[^ ]+ — BLOCK/);
  assert.match(text, /Audit summary: \d+ sealed nodes/);
  assert.ok(text.includes(`head #${graph.summary.headHash.slice(0, 12)}`));
});

import { extensionReceiptToAuditEntry, sealExtensionReceipts, type ExtensionReceipt } from "../src/audit-graph.js";

test("extension receipts seal to the canonical head hash", () => {
  // The real 22 Dec 2026 PancakeSwap package (newest-first, as exported).
  const pkg: ExtensionReceipt[] = [
    { timestamp: "2026-12-22T04:44:33.030Z", verdict: "QUEUE", action: "continue", rule: "R_CONTRACT_CALL_REVIEW", method: "eth_sendTransaction", origin: "https://pancake.xyz", spender: "0x2f68417a18da681589f4ea64b9cc9839209acff7", override: false, policyVersion: "1.0.1" },
    { timestamp: "2026-12-22T04:40:25.024Z", verdict: "QUEUE", action: "continue", rule: "R_WALLET_SETTING_REVIEW", method: "wallet_watchAsset", origin: "https://pancake.xyz", spender: null, override: false, policyVersion: "1.0.1" },
    { timestamp: "2026-12-22T04:39:34.785Z", verdict: "QUEUE", action: "continue", rule: "R_WALLET_SETTING_REVIEW", method: "wallet_switchEthereumChain", origin: "https://pancake.xyz", spender: null, override: false, policyVersion: "1.0.1" },
    { timestamp: "2026-12-22T04:39:28.767Z", verdict: "QUEUE", action: "continue", rule: "R_CONNECT_REVIEW", method: "eth_requestAccounts", origin: "https://pancake.xyz", spender: null, override: false, policyVersion: "1.0.1" },
    { timestamp: "2026-12-22T04:39:11.511Z", verdict: "QUEUE", action: "continue", rule: "R_UNKNOWN_METHOD", method: "metamask_getProviderState", origin: "https://pancake.xyz", spender: null, override: false, policyVersion: "1.0.1" },
  ];
  const graph = sealExtensionReceipts(pkg);
  assert.equal(graph.summary.headHash, "ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b");
  assert.deepEqual(graph.summary.verdicts, { ALLOW: 0, WARN: 5, BLOCK: 0 });
  assert.equal(verifyAuditGraph(graph).ok, true);
  const entry = extensionReceiptToAuditEntry(pkg[0]);
  assert.equal(entry.step, "policy:eth_sendTransaction");
  assert.equal(entry.explanation, "Verdict WARN continue");
});
