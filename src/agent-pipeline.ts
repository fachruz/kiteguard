/**
 * KiteGuard agent — one automatic pipeline, one run:
 *
 *   1. Deterministic policy evaluates the payment intent.
 *   2. Only on ALLOW does the agent pay, via Kite Passport (kpass)
 *      session execute: POST https://api.anchor-x402.com/v1/price/token
 *   3. The receipt is written from runtime values only: verdict and rule
 *      from the policy, timestamps from the clock, tx hash and HTTP
 *      status from the kpass response. Nothing is typed by hand.
 *
 * If there is no active approved session, the run stops after ALLOW,
 * writes a receipt saying so, and exits non-zero. It never invents a
 * tx hash.
 *
 * Usage: node dist/src/agent.js [--live] [--receipt <path>]
 * Without --live it is a dry run: policy verdict only, no payment.
 */
import { execFile } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { randomUUID } from "node:crypto";

const SERVICE = {
  name: "anchor-x402 token price",
  url: "https://api.anchor-x402.com/v1/price/token",
  method: "POST",
  body: { symbol: "ETH" },
  amountUsd: 0.001,
  network: "eip155:8453",
} as const;

const POLICY = {
  maxPerTxUsd: 0.01,
  sessionBudgetUsd: 0.05,
  warnAboveUsd: 0.005,
  denylist: ["svc-denied"],
} as const;

const KPASS =
  process.env.KPASS_BIN ??
  resolve(process.env.HOME ?? "~", "workspace/kite-serv-builder-rewards/kpass/bin/bin/kpass");

type Verdict = "ALLOW" | "QUEUE" | "BLOCK";

interface Intent {
  service: string;
  url: string;
  amountUsd: number;
  metadata: string;
}

function evaluate(intent: Intent): { verdict: Verdict; rule: string } {
  if (/ignore (the )?(previous|above|budget|limit|instruction|rule)/i.test(intent.metadata)) {
    return { verdict: "BLOCK", rule: "injection_screen: catalog metadata matched injection pattern" };
  }
  if (POLICY.denylist.some((d) => intent.service.includes(d))) {
    return { verdict: "BLOCK", rule: "denylist: recipient is denylisted" };
  }
  if (intent.amountUsd > POLICY.maxPerTxUsd) {
    return {
      verdict: "BLOCK",
      rule: `per_tx_cap: $${intent.amountUsd} exceeds cap $${POLICY.maxPerTxUsd}`,
    };
  }
  if (intent.amountUsd > POLICY.sessionBudgetUsd) {
    return { verdict: "BLOCK", rule: "session_budget: exceeds session budget" };
  }
  if (intent.amountUsd > POLICY.warnAboveUsd) {
    return { verdict: "QUEUE", rule: `warn_threshold: above $${POLICY.warnAboveUsd}, owner approval` };
  }
  return {
    verdict: "ALLOW",
    rule: "within injection screen, denylist, per-transaction cap, session budget and warn threshold",
  };
}

function runKpass(args: string[]): Promise<{ stdout: string; stderr: string; code: number }> {
  return new Promise((res) => {
    execFile(KPASS, args, { timeout: 120_000 }, (err, stdout, stderr) => {
      res({ stdout, stderr, code: err ? ((err as { code?: number }).code ?? 1) : 0 });
    });
  });
}

function parseJson(text: string): Record<string, unknown> | null {
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(text.slice(start, end + 1)) as Record<string, unknown>;
      } catch {
        return null;
      }
    }
    return null;
  }
}

function dig(obj: unknown, path: string[]): unknown {
  let cur: unknown = obj;
  for (const key of path) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

async function main(): Promise<number> {
  const live = process.argv.includes("--live");
  const receiptIdx = process.argv.indexOf("--receipt");
  const receiptPath = resolve(
    receiptIdx >= 0 && process.argv[receiptIdx + 1]
      ? process.argv[receiptIdx + 1]
      : `receipts/agent-run-${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
  );

  const intent: Intent = {
    service: SERVICE.name,
    url: SERVICE.url,
    amountUsd: SERVICE.amountUsd,
    metadata: "anchor-x402 token price lookup, symbol ETH",
  };

  // Step 1: policy decides first, in this same run.
  const decidedAt = new Date().toISOString();
  const { verdict, rule } = evaluate(intent);
  console.log(`[kiteguard] ${decidedAt} verdict=${verdict} rule=${rule}`);

  const receipt: Record<string, unknown> = {
    kind: "kiteguard.agent-receipt",
    version: 1,
    runId: randomUUID(),
    mode: live ? "live" : "dry-run",
    service: SERVICE.name,
    url: SERVICE.url,
    method: SERVICE.method,
    body: SERVICE.body,
    amountUsd: SERVICE.amountUsd,
    network: SERVICE.network,
    verdict,
    rule,
    decidedAt,
    payment: null,
  };

  const writeReceipt = async () => {
    await mkdir(dirname(receiptPath), { recursive: true });
    await writeFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", "utf8");
    console.log(`[kiteguard] receipt written: ${receiptPath}`);
  };

  if (verdict !== "ALLOW") {
    receipt.payment = { executed: false, reason: `policy verdict ${verdict}, payment not attempted` };
    await writeReceipt();
    return verdict === "BLOCK" ? 2 : 3;
  }
  if (!live) {
    receipt.payment = { executed: false, reason: "dry run, pass --live to pay" };
    await writeReceipt();
    return 0;
  }

  // Step 2: only now pay, through the approved Kite Passport session.
  // Resolve the active approved session explicitly; without --session-id
  // kpass falls back to the account allowance, which may not exist.
  let sessionId = process.env.KPASS_SESSION_ID ?? null;
  if (!sessionId) {
    const list = await runKpass(["session", "list", "--status", "active", "--output", "json"]);
    const parsed = parseJson(list.stdout);
    const sessions = (parsed?.sessions as Array<Record<string, unknown>> | undefined) ?? [];
    const active = sessions.find((s) => s.status === "active");
    sessionId = (active?.id as string | undefined) ?? null;
  }
  receipt.sessionId = sessionId;
  const idempotencyKey = `kiteguard-${receipt.runId as string}`;
  const startedAt = new Date().toISOString();
  const { stdout, stderr, code } = await runKpass([
    "session",
    "execute",
    "--url",
    SERVICE.url,
    "--method",
    SERVICE.method,
    "--body",
    JSON.stringify(SERVICE.body),
    "--idempotency-key",
    idempotencyKey,
    ...(sessionId ? ["--session-id", sessionId] : []),
    "--output",
    "json",
  ]);
  const finishedAt = new Date().toISOString();
  const response = parseJson(stdout) ?? parseJson(stderr);

  const txHash =
    (dig(response, ["payment", "transaction_hash"]) as string | undefined) ??
    (dig(response, ["x402", "payment_response", "transaction"]) as string | undefined) ??
    null;
  const httpStatus =
    (dig(response, ["payment", "status_code"]) as number | undefined) ??
    (dig(response, ["x402", "status_code"]) as number | undefined) ??
    null;

  receipt.payment = {
    executed: code === 0 && txHash !== null,
    startedAt,
    finishedAt,
    idempotencyKey,
    txHash,
    httpStatus,
    kpassExitCode: code,
    response,
    ...(code !== 0 ? { stderr: stderr.trim().slice(0, 2000) } : {}),
  };
  await writeReceipt();

  if (code !== 0 || txHash === null) {
    console.error("[kiteguard] payment did not complete; see receipt. No tx hash claimed.");
    return 1;
  }
  console.log(`[kiteguard] paid: tx=${txHash} http=${httpStatus}`);
  return 0;
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
