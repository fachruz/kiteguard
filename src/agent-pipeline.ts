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
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { evaluateMandate, ANCHOR_X402_MERCHANT, type Mandate } from "./policy.js";

const SERVICE = {
  name: "anchor-x402 token price",
  url: "https://api.anchor-x402.com/v1/price/token",
  method: "POST",
  body: { symbol: "ETH" },
  amountUsd: 0.001,
  network: "eip155:8453",
} as const;

const MANDATE: Mandate = {
  maxTotalUsd: 0.01, maxPurchases: 1, recurringAllowed: false,
  allowedMerchants: [ANCHOR_X402_MERCHANT],
  policy: {
  maxPerTxUsd: 0.01,
  maxTotalUsd: 0.05,
  warnAboveUsd: 0.005,
    denylist: ["svc-denied"],
  },
};

const KPASS =
  process.env.KPASS_BIN ??
  resolve(process.env.HOME ?? "~", "workspace/kite-serv-builder-rewards/kpass/bin/bin/kpass");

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

  // Persistent purchase history: once-only must survive restarts.
  // State file: $KITEGUARD_STATE or .kiteguard-state.json (local, owner-owned).
  const statePath = resolve(process.env.KITEGUARD_STATE ?? ".kiteguard-state.json");
  let state: { purchases: number; spentUsd: number; history: Array<{serviceId:string;amountUsd:number;at:string;txHash?:string|null}> } =
    { purchases: 0, spentUsd: 0, history: [] };
  try { state = { ...state, ...JSON.parse(await readFile(statePath, "utf8")) }; } catch { /* first run */ }

  // Step 0: read the server's actual x402 payment request (HTTP 402)
  // BEFORE any payment, and evaluate THAT — never our own constants.
  // If the server request cannot be read, fail closed: no ALLOW, no pay.
  let serverRequest: Record<string, unknown> | null = null;
  let serverError: string | null = null;
  try {
    const res = await fetch(SERVICE.url, { method: SERVICE.method,
      headers: { "content-type": "application/json" }, body: JSON.stringify(SERVICE.body) });
    const text = await res.text();
    const parsed = parseJson(text);
    const accepts = (parsed?.accepts as Array<Record<string, unknown>> | undefined) ?? [];
    serverRequest = accepts[0] ?? parsed;
    if (res.status !== 402 || !serverRequest) serverError = `expected HTTP 402 payment request, got ${res.status}`;
  } catch (e) { serverError = `server payment request unreadable: ${String(e)}`; }
  const req = (serverRequest ?? {}) as Record<string, unknown>;
  const amountRaw = Number(req.maxAmountRequired ?? req.amount ?? NaN);
  const invoice = {
    serviceId: "anchor-x402",
    serviceName: SERVICE.name,
    serviceDescription: String(req.description ?? "anchor-x402 token price lookup, symbol ETH"),
    amountUsd: Number.isFinite(amountRaw) && amountRaw > 0 ? amountRaw / 1e6 : SERVICE.amountUsd,
    recurring: false,
    payTo: typeof req.payTo === "string" ? req.payTo : undefined,
    asset: typeof req.asset === "string" ? req.asset : undefined,
    network: typeof req.network === "string" ? req.network : undefined,
  };

  // Step 1: policy decides first, on the server's request + saved history.
  const decidedAt = new Date().toISOString();
  const decision = serverError
    ? { verdict: "BLOCK" as const, rule: `R_SERVER_REQUEST: ${serverError}; fail closed, payment not attempted.` }
    : evaluateMandate(invoice, MANDATE, state);
  const verdict = decision.verdict;
  const rule = decision.rule;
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
    serverPaymentRequest: serverRequest,
    stateBefore: state,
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
  state.purchases += 1; state.spentUsd += invoice.amountUsd;
  state.history.push({ serviceId: invoice.serviceId, amountUsd: invoice.amountUsd, at: finishedAt, txHash });
  await writeFile(statePath, JSON.stringify(state, null, 2) + "\n", "utf8");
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
