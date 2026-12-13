/**
 * Decision-graph export — the receipt log as a graph.
 *
 * KiteGuard's core workflow also runs as a SERV Graph on OpenServ
 * (Graph Sharding): every payment decision is a visible, auditable
 * node instead of a line buried in a log file. This module brings
 * that same shape back into the repo: it turns the JSONL receipt
 * trail a run already produces into a node/edge decision graph that
 * can be rendered, diffed, screenshotted, or fed to a graph viewer.
 *
 * The split the receipts enforce is preserved per node:
 *   rule        — the deterministic fact that decided the step
 *   explanation — SERV's commentary about the step
 * A graph node never merges the two. The model proposes and
 * explains; the code decides; the graph shows both, labelled.
 */

import type { ReceiptEntry } from "./receipts.js";
import type { Verdict } from "./policy.js";

export type GraphNodeKind =
  | "plan"
  | "search"
  | "ranking"
  | "policy"
  | "session"
  | "payment"
  | "step";

export interface GraphNode {
  id: string;
  kind: GraphNodeKind;
  /** The receipt step this node came from, verbatim. */
  step: string;
  /** Short human label for rendering. */
  label: string;
  /** The deterministic rule that decided this step. */
  rule: string;
  /** SERV's commentary. Never the reason money moved. */
  explanation: string;
  /** Present on policy nodes: the verdict the engine returned. */
  verdict?: Verdict;
  ts: string;
}

export interface GraphEdge {
  from: string;
  to: string;
  /** Why execution flowed from one node to the next. */
  label: string;
}

export interface DecisionGraph {
  generatedAt: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  summary: {
    verdicts: Record<Verdict, number>;
    payments: number;
    /** True when any policy node returned BLOCK. */
    blocked: boolean;
  };
}

function kindOf(step: string): GraphNodeKind {
  if (step === "plan" || step === "search" || step === "ranking" || step === "session") {
    return step;
  }
  if (step.startsWith("policy:")) return "policy";
  if (step.startsWith("payment-")) return "payment";
  return "step";
}

const LABELS: Record<GraphNodeKind, string> = {
  plan: "SERV plan",
  search: "Catalog search",
  ranking: "SERV ranking",
  policy: "Policy gate",
  session: "Kite session",
  payment: "x402 payment",
  step: "Step",
};

/** Policy receipts record the verdict in the explanation: "Verdict BLOCK …". */
function verdictOf(entry: ReceiptEntry): Verdict | undefined {
  const m = entry.explanation.match(/Verdict (ALLOW|WARN|BLOCK)\b/);
  return m ? (m[1] as Verdict) : undefined;
}

/**
 * Build the decision graph for one run from its receipt entries, in
 * the order they were recorded. Edges follow execution order; the
 * edge out of a policy node is labelled with its verdict, so a
 * BLOCK is visible as the point where the flow stopped — or, when
 * the agent moved on to the next candidate, as the branch that was
 * refused.
 */
export function buildDecisionGraph(entries: readonly ReceiptEntry[]): DecisionGraph {
  const nodes: GraphNode[] = entries.map((entry, i) => {
    const kind = kindOf(entry.step);
    const verdict = kind === "policy" ? verdictOf(entry) : undefined;
    return {
      id: `n${i + 1}`,
      kind,
      step: entry.step,
      label: verdict ? `${LABELS[kind]} — ${verdict}` : LABELS[kind],
      rule: entry.rule,
      explanation: entry.explanation,
      ...(verdict ? { verdict } : {}),
      ts: entry.ts,
    };
  });

  const edges: GraphEdge[] = [];
  for (let i = 1; i < nodes.length; i++) {
    const prev = nodes[i - 1];
    edges.push({
      from: prev.id,
      to: nodes[i].id,
      label: prev.verdict ? `verdict ${prev.verdict}` : "then",
    });
  }

  const verdicts: Record<Verdict, number> = { ALLOW: 0, WARN: 0, BLOCK: 0 };
  for (const node of nodes) {
    if (node.verdict) verdicts[node.verdict]++;
  }

  return {
    generatedAt: new Date().toISOString(),
    nodes,
    edges,
    summary: {
      verdicts,
      payments: nodes.filter((n) => n.kind === "payment").length,
      blocked: verdicts.BLOCK > 0,
    },
  };
}

/**
 * Render the graph as a plain-text trail — one block per node, rule
 * and explanation kept apart, verdicts impossible to miss. This is
 * the terminal twin of the SERV Graph view: same nodes, same order,
 * no screenshot required to audit a run.
 */
export function renderDecisionGraph(graph: DecisionGraph): string {
  const lines: string[] = [];
  graph.nodes.forEach((node, i) => {
    const marker = node.verdict === "BLOCK" ? "✕" : node.verdict === "WARN" ? "!" : "●";
    lines.push(`${i === 0 ? " " : "│"}`);
    lines.push(`${marker} [${node.id}] ${node.label}  (${node.step})`);
    lines.push(`    rule: ${node.rule}`);
    lines.push(`    serv: ${node.explanation}`);
  });
  const { verdicts, payments } = graph.summary;
  lines.push(
    `\nGraph summary: ${graph.nodes.length} nodes · ` +
      `ALLOW ${verdicts.ALLOW} / WARN ${verdicts.WARN} / BLOCK ${verdicts.BLOCK} · ` +
      `${payments} payment(s)`,
  );
  return lines.join("\n");
}
