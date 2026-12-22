/**
 * Audit-graph export — the second graph: proof, not decision.
 *
 * KiteGuard runs two graphs over the same run:
 *
 *   1. Decision graph (src/graph.ts) — decides. Plan → policy
 *      verdicts (ALLOW / WARN / BLOCK) → Kite session → x402 payment.
 *   2. Audit graph (this module) — proves. Every receipt becomes a
 *      node sealed into a SHA-256 hash chain: each node's hash binds
 *      its own contents (timestamp, step, deciding rule, SERV
 *      explanation, data) to the hash of the node before it.
 *
 * Change, delete, or insert any receipt after the fact and
 * verification fails at that node — the trail cannot be quietly
 * rewritten to hide a BLOCK or invent an ALLOW. (Order: this module
 * seals entries in recorded order and detects reordering against a
 * sealed graph; the extension-receipt seal below canonicalizes
 * chronological order first, so package order alone is not proof
 * there — editing a timestamp is what breaks that head.) The
 * decision graph shows what happened; the audit graph makes that
 * account checkable by anyone holding the receipts, with no trust
 * in the agent needed after the head hash is published (before
 * that, a seal proves nothing about receipts never committed to).
 */

import { createHash } from "node:crypto";
import type { ReceiptEntry } from "./receipts.js";
import type { Verdict } from "./policy.js";

/** Hash every chain starts from. Fixed and public on purpose. */
export const AUDIT_GENESIS_HASH = "0".repeat(64);

export interface AuditNode {
  id: string;
  /** Position in the trail, 0-based. Order is part of the proof. */
  index: number;
  step: string;
  ts: string;
  /** The deterministic rule that decided the step, verbatim. */
  rule: string;
  /** SERV's commentary, verbatim. Sealed, but never the decider. */
  explanation: string;
  data?: Record<string, unknown>;
  /** Present on policy steps: the verdict the engine returned. */
  verdict?: Verdict;
  prevHash: string;
  hash: string;
}

export interface AuditEdge {
  from: string;
  to: string;
  /** Each edge is a hash link: `to` seals `from`'s hash inside its own. */
  label: "hash-chain";
}

export interface AuditGraph {
  generatedAt: string;
  algorithm: "sha256";
  genesisHash: string;
  nodes: AuditNode[];
  edges: AuditEdge[];
  summary: {
    entries: number;
    verdicts: Record<Verdict, number>;
    payments: number;
    /** Hash of the last node — the one value an auditor pins down. */
    headHash: string;
  };
}

export interface AuditFailure {
  nodeId: string;
  reason: string;
}

export interface AuditVerification {
  ok: boolean;
  checked: number;
  failures: AuditFailure[];
}

/** Stable JSON: object keys sorted at every depth, so hashing is exact. */
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
}

function hashNode(prevHash: string, entry: ReceiptEntry): string {
  const payload = canonical({
    ts: entry.ts,
    step: entry.step,
    rule: entry.rule,
    explanation: entry.explanation,
    data: entry.data ?? null,
  });
  return createHash("sha256")
    .update(`kiteguard-audit-v1\n${prevHash}\n${payload}`)
    .digest("hex");
}

function verdictOf(entry: ReceiptEntry): Verdict | undefined {
  if (!entry.step.startsWith("policy:")) return undefined;
  const m = entry.explanation.match(/Verdict (ALLOW|WARN|BLOCK)\b/);
  return m ? (m[1] as Verdict) : undefined;
}

/**
 * Seal a run's receipt trail into the audit graph. Nodes keep the
 * recorded order; edges are the hash links between consecutive nodes.
 */
export function buildAuditGraph(entries: readonly ReceiptEntry[]): AuditGraph {
  const nodes: AuditNode[] = [];
  let prevHash = AUDIT_GENESIS_HASH;
  entries.forEach((entry, index) => {
    const hash = hashNode(prevHash, entry);
    const verdict = verdictOf(entry);
    nodes.push({
      id: `a${index + 1}`,
      index,
      step: entry.step,
      ts: entry.ts,
      rule: entry.rule,
      explanation: entry.explanation,
      ...(entry.data !== undefined ? { data: entry.data } : {}),
      ...(verdict ? { verdict } : {}),
      prevHash,
      hash,
    });
    prevHash = hash;
  });

  const edges: AuditEdge[] = [];
  for (let i = 1; i < nodes.length; i++) {
    edges.push({ from: nodes[i - 1].id, to: nodes[i].id, label: "hash-chain" });
  }

  const verdicts: Record<Verdict, number> = { ALLOW: 0, WARN: 0, BLOCK: 0 };
  for (const node of nodes) {
    if (node.verdict) verdicts[node.verdict]++;
  }

  return {
    generatedAt: new Date().toISOString(),
    algorithm: "sha256",
    genesisHash: AUDIT_GENESIS_HASH,
    nodes,
    edges,
    summary: {
      entries: nodes.length,
      verdicts,
      payments: nodes.filter((n) => n.step.startsWith("payment-")).length,
      headHash: prevHash,
    },
  };
}

/**
 * Verify an audit graph against itself: every node's hash must
 * recompute from its contents and its predecessor's hash, the chain
 * links and edges must be in order, and the summary head must match.
 * Any edited, inserted, deleted, or reordered node breaks the chain
 * at the first touched position.
 */
export function verifyAuditGraph(graph: AuditGraph): AuditVerification {
  const failures: AuditFailure[] = [];
  let prevHash = graph.genesisHash;
  if (graph.genesisHash !== AUDIT_GENESIS_HASH) {
    failures.push({ nodeId: "genesis", reason: "genesis hash is not the public constant" });
  }

  graph.nodes.forEach((node, i) => {
    if (node.index !== i) {
      failures.push({ nodeId: node.id, reason: `index ${node.index} out of order at position ${i}` });
    }
    if (node.prevHash !== prevHash) {
      failures.push({ nodeId: node.id, reason: "prevHash does not match the previous node's hash" });
    }
    const recomputed = hashNode(node.prevHash, node);
    if (recomputed !== node.hash) {
      failures.push({ nodeId: node.id, reason: "hash does not recompute — contents were altered after sealing" });
    }
    prevHash = node.hash;
  });

  if (graph.edges.length !== Math.max(0, graph.nodes.length - 1)) {
    failures.push({ nodeId: "edges", reason: "edge count does not match node count" });
  }
  graph.edges.forEach((edge, i) => {
    if (edge.from !== graph.nodes[i]?.id || edge.to !== graph.nodes[i + 1]?.id) {
      failures.push({ nodeId: edge.to, reason: "edge does not link consecutive nodes in order" });
    }
  });

  if (graph.summary.headHash !== prevHash) {
    failures.push({ nodeId: "head", reason: "summary headHash does not match the last node's hash" });
  }
  if (graph.summary.entries !== graph.nodes.length) {
    failures.push({ nodeId: "head", reason: "summary entry count does not match node count" });
  }

  return { ok: failures.length === 0, checked: graph.nodes.length, failures };
}

/**
 * Verify a receipt trail against a previously sealed audit graph —
 * the auditor's check. Rebuilds the chain from the receipts as they
 * stand now and compares node by node, so a receipt edited, dropped,
 * inserted, or reordered since sealing is caught at its position.
 */
export function verifyReceiptsAgainstAuditGraph(
  entries: readonly ReceiptEntry[],
  graph: AuditGraph,
): AuditVerification {
  const rebuilt = buildAuditGraph(entries);
  const failures: AuditFailure[] = [];

  if (rebuilt.nodes.length !== graph.nodes.length) {
    failures.push({
      nodeId: "head",
      reason: `trail has ${rebuilt.nodes.length} entries, sealed graph has ${graph.nodes.length}`,
    });
  }
  const shared = Math.min(rebuilt.nodes.length, graph.nodes.length);
  for (let i = 0; i < shared; i++) {
    if (rebuilt.nodes[i].hash !== graph.nodes[i].hash) {
      failures.push({
        nodeId: graph.nodes[i].id,
        reason: "receipt no longer hashes to its sealed node — altered, dropped, or reordered",
      });
      break; // first divergence is the finding; the rest is cascade
    }
  }
  if (failures.length === 0 && rebuilt.summary.headHash !== graph.summary.headHash) {
    failures.push({ nodeId: "head", reason: "head hash differs from the sealed graph" });
  }

  return { ok: failures.length === 0, checked: shared, failures };
}

/**
 * Render the audit graph as a plain-text chain — one sealed node per
 * block, short hashes, verdicts impossible to miss. The terminal twin
 * of the audit view: pin the head hash anywhere public and the whole
 * trail behind it becomes tamper-evident.
 */
export function renderAuditGraph(graph: AuditGraph): string {
  const lines: string[] = [];
  graph.nodes.forEach((node, i) => {
    const marker = node.verdict === "BLOCK" ? "✕" : node.verdict === "WARN" ? "!" : "●";
    lines.push(`${i === 0 ? " " : "│"}`);
    lines.push(
      `${marker} [${node.id}] ${node.step}` +
        (node.verdict ? ` — ${node.verdict}` : "") +
        `  #${node.hash.slice(0, 12)} ← #${node.prevHash.slice(0, 12)}`,
    );
    lines.push(`    rule: ${node.rule}`);
  });
  const { verdicts, payments, headHash } = graph.summary;
  lines.push(
    `\nAudit summary: ${graph.nodes.length} sealed nodes · ` +
      `ALLOW ${verdicts.ALLOW} / WARN ${verdicts.WARN} / BLOCK ${verdicts.BLOCK} · ` +
      `${payments} payment(s) · head #${headHash.slice(0, 12)}`,
  );
  return lines.join("\n");
}

/** Receipt shape recorded by the browser extension (v1.0.3+). */
export interface ExtensionReceipt {
  timestamp: string;
  verdict: "ALLOW" | "QUEUE" | "BLOCK";
  action: string;
  rule: string;
  method: string;
  origin: string;
  spender: string | null;
  override: boolean;
  policyVersion: string;
}

/**
 * Canonical extension-receipt → audit-entry mapping. This is the one
 * format both sides must use: the extension seal package, the local
 * seal, and the OpenServ audit-graph input. QUEUE is the extension's
 * name for the repo engine's WARN, so the explanation carries WARN
 * (what verdict counters parse) while `data` keeps the receipt
 * verbatim, QUEUE included. Sort receipts chronologically first;
 * order is part of the proof.
 */
export function extensionReceiptToAuditEntry(receipt: ExtensionReceipt): ReceiptEntry {
  const verdict = receipt.verdict === "QUEUE" ? "WARN" : receipt.verdict;
  return {
    ts: receipt.timestamp,
    step: `policy:${receipt.method}`,
    rule: receipt.rule,
    explanation: `Verdict ${verdict} ${receipt.action}`,
    data: { ...receipt },
  };
}

export function sealExtensionReceipts(receipts: readonly ExtensionReceipt[]): AuditGraph {
  const chronological = [...receipts].sort((a, b) => (a.timestamp < b.timestamp ? -1 : 1));
  return buildAuditGraph(chronological.map(extensionReceiptToAuditEntry));
}
