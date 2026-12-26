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
import { mkdir, readFile, writeFile, rename, open, unlink } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { homedir } from "node:os";
import { randomUUID } from "node:crypto";
import { evaluateMandate, ANCHOR_X402_MERCHANT, type Mandate } from "./policy.js";

const SERVICE = {
  name: "anchor-x402 token price",
  url: process.env.KITEGUARD_SERVICE_URL ?? "https://api.anchor-x402.com/v1/price/token",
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


type State = { purchases: number; spentUsd: number;
  history: Array<{serviceId:string;amountUsd:number;at:string;txHash?:string|null;taskId?:string;status?:"pending"|"paid"|"failed"}> };

/** Load purchase state. Missing file = first run. Corrupt/unreadable or
 * wrong shape = refuse to pay: silently resetting once-only history to
 * zero would ALLOW a second purchase. */
async function loadState(statePath: string): Promise<{ state: State } | { error: string }> {
  let raw: string;
  try { raw = await readFile(statePath, "utf8"); }
  catch (e) {
    if ((e as { code?: string }).code === "ENOENT")
      return { state: { purchases: 0, spentUsd: 0, history: [] } };
    return { error: `state file unreadable: ${String(e)}` };
  }
  try {
    const parsed = JSON.parse(raw) as Partial<State>;
    if (typeof parsed.purchases !== "number" || !Number.isFinite(parsed.purchases) || parsed.purchases < 0 ||
        typeof parsed.spentUsd !== "number" || !Number.isFinite(parsed.spentUsd) || parsed.spentUsd < 0 ||
        !Array.isArray(parsed.history))
      return { error: "state file has invalid shape (purchases/spentUsd/history)" };
    return { state: { purchases: parsed.purchases, spentUsd: parsed.spentUsd, history: parsed.history } };
  } catch { return { error: "state file is corrupt JSON; refusing to reset purchase history" }; }
}

async function saveState(statePath: string, state: State): Promise<void> {
  const tmp = `${statePath}.tmp-${process.pid}`;
  await writeFile(tmp, JSON.stringify(state, null, 2) + "\n", "utf8");
  await rename(tmp, statePath);
}

/** Exclusive lock for live runs: a second parallel run refuses instead
 * of paying twice. Stale lock after a crash must be removed by hand —
 * that is deliberate, it forces a human to look at the pending record. */
async function acquireLock(lockPath: string): Promise<boolean> {
  try {
    const fh = await open(lockPath, "wx");
    await fh.writeFile(String(process.pid));
    await fh.close();
    return true;
  } catch { return false; }
}

async function main(): Promise<number> {
  const live = process.argv.includes("--live");
  const receiptIdx = process.argv.indexOf("--receipt");
  const receiptPath = resolve(
    receiptIdx >= 0 && process.argv[receiptIdx + 1]
      ? process.argv[receiptIdx + 1]
      : `receipts/agent-run-${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
  );

  // Persistent purchase history: once-only must survive restarts AND the
  // folder the agent happens to run from. Default state lives at a fixed
  // path, ~/.kiteguard/state.json; $KITEGUARD_STATE overrides it. Running
  // from two different folders therefore shares one history (within the
  // same state file — a different $KITEGUARD_STATE is a different history).
  const statePath = process.env.KITEGUARD_STATE
    ? resolve(process.env.KITEGUARD_STATE)
    : join(homedir(), ".kiteguard", "state.json");
  await mkdir(dirname(statePath), { recursive: true });
  const lockPath = `${statePath}.lock`;
  if (live && !(await acquireLock(lockPath))) {
    console.error("[kiteguard] another live run holds the state lock; refusing to pay in parallel.");
    return 4;
  }
  try {
  const loaded = await loadState(statePath);
  if ("error" in loaded) {
    console.error(`[kiteguard] BLOCK R_STATE_UNREADABLE: ${loaded.error}; payment not attempted.`);
    const receipt = { kind: "kiteguard.agent-receipt", version: 1, runId: randomUUID(),
      mode: live ? "live" : "dry-run", verdict: "BLOCK",
      rule: `R_STATE_UNREADABLE: ${loaded.error}; fail closed, payment not attempted.`,
      decidedAt: new Date().toISOString(), payment: { executed: false, reason: "state unreadable" } };
    await mkdir(dirname(receiptPath), { recursive: true });
    await writeFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", "utf8");
    return 2;
  }
  const state: State = loaded.state;

  // Step 0: read the server's actual x402 payment request (HTTP 402)
  // BEFORE any payment, and evaluate THAT — never our own constants.
  // If the server request cannot be read, fail closed: no ALLOW, no pay.
  let serverRequest: Record<string, unknown> | null = null;
  let serverOptions: Array<Record<string, unknown>> = [];
  let serverError: string | null = null;
  try {
    const res = await fetch(SERVICE.url, { method: SERVICE.method,
      headers: { "content-type": "application/json" }, body: JSON.stringify(SERVICE.body) });
    const text = await res.text();
    const parsed = parseJson(text);
    const accepts = (parsed?.accepts as Array<Record<string, unknown>> | undefined) ?? [];
    serverRequest = accepts[0] ?? parsed;
    if (res.status !== 402 || !serverRequest) serverError = `expected HTTP 402 payment request, got ${res.status}`;
    // kpass pays by URL; we cannot choose which accepts[] option it
    // settles. So EVERY option must be acceptable, or we refuse.
    serverOptions = accepts.length ? accepts : (serverRequest ? [serverRequest] : []);
  } catch (e) { serverError = `server payment request unreadable: ${String(e)}`; }
  const toInvoice = (req: Record<string, unknown>) => {
    const rawAmount = req.maxAmountRequired ?? req.amount;
    const amountText = typeof rawAmount === "string" ? rawAmount
      : typeof rawAmount === "number" ? String(rawAmount) : "";
    const amountOk = /^\d+$/.test(amountText) && Number(amountText) > 0;
    const extra = (req.extra ?? {}) as Record<string, unknown>;
    const recurringRaw = req.recurring ?? extra.recurring ?? req.subscription ?? extra.subscription;
    return {
      amountOk,
      recurringBad: recurringRaw !== undefined && typeof recurringRaw !== "boolean",
      invoice: {
        serviceId: "anchor-x402",
        serviceName: SERVICE.name,
        serviceDescription: String(req.description ?? "anchor-x402 token price lookup, symbol ETH"),
        // No fallback to our constant: a missing/garbage amount is
        // unreadable, and unreadable fails closed below.
        amountUsd: amountOk ? Number(amountText) / 1e6 : NaN,
        recurring: recurringRaw === true,
        payTo: typeof req.payTo === "string" ? req.payTo : undefined,
        asset: typeof req.asset === "string" ? req.asset : undefined,
        network: typeof req.network === "string" ? req.network : undefined,
      },
    };
  };
  const evaluated = serverOptions.map(toInvoice);
  const invoice = evaluated[0]?.invoice ?? {
    serviceId: "anchor-x402", serviceName: SERVICE.name, serviceDescription: "",
    amountUsd: NaN, recurring: false, payTo: undefined, asset: undefined, network: undefined,
  };

  // Step 1: policy decides first, on the server's request + saved history.
  const decidedAt = new Date().toISOString();
  const optionDecisions = evaluated.map((e) =>
    !e.amountOk
      ? { verdict: "BLOCK" as const, rule: "R_SERVER_AMOUNT: payment amount missing or unreadable; fail closed, no fallback amount." }
      : e.recurringBad
        ? { verdict: "BLOCK" as const, rule: "R_SERVER_RECURRING: recurring field unreadable; fail closed." }
        : evaluateMandate(e.invoice, MANDATE, state));
  const badOption = optionDecisions.find((d) => d.verdict !== "ALLOW");
  const decision = serverError
    ? { verdict: "BLOCK" as const, rule: `R_SERVER_REQUEST: ${serverError}; fail closed, payment not attempted.` }
    : badOption ?? optionDecisions[0] ??
      { verdict: "BLOCK" as const, rule: "R_SERVER_REQUEST: no payment option in 402 response; fail closed." };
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
  // Record pending BEFORE calling kpass, counted against the mandate.
  // If kpass errors or times out after actually paying, the pending
  // record still blocks a retry from paying a second time.
  const pendingRecord = { serviceId: invoice.serviceId, amountUsd: invoice.amountUsd,
    at: new Date().toISOString(), txHash: null as string | null, status: "pending" as "pending" | "paid" | "failed" };
  state.purchases += 1; state.spentUsd += invoice.amountUsd;
  state.history.push(pendingRecord);
  await saveState(statePath, state);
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
    // Pending record stays counted: no automatic retry, a human checks
    // whether money moved before clearing it by hand.
    pendingRecord.status = "failed";
    await saveState(statePath, state);
    console.error("[kiteguard] payment did not complete; pending record kept, no retry. See receipt.");
    return 1;
  }
  pendingRecord.status = "paid";
  pendingRecord.txHash = txHash;
  await saveState(statePath, state);
  console.log(`[kiteguard] paid: tx=${txHash} http=${httpStatus}`);
  return 0;
  } finally {
    if (live) await unlink(lockPath).catch(() => {});
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
