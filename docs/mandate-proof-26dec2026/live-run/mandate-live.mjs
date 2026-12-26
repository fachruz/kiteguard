// Live mandate runner: repo engine evaluateMandate via ../mandate-engine.mjs in front of the
// 22 Dec agent pipeline payment path (kpass session execute anchor-x402).
// Sequence in ONE run: ALLOW sah -> pay live 0.001 (only with approved
// session) -> recurring BLOCK (signer not called) -> new merchant QUEUE
// (signer not called) -> second purchase BLOCK once-only.
// Without --live + KPASS_SESSION_ID it refuses to pay.
import { execFile } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { decide, MANDATE } from "../mandate-engine.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const KPASS = process.env.KPASS_BIN ?? resolve(process.env.HOME, "workspace/kite-serv-builder-rewards/kpass/bin/bin/kpass");
const live = process.argv.includes("--live");
const sessionId = process.env.KPASS_SESSION_ID ?? null;
if (live && !sessionId) { console.error("REFUSED: --live needs KPASS_SESSION_ID from Fachruz-approved session"); process.exit(2); }

const run = (args) => new Promise((res) => execFile(KPASS, args, { timeout: 120000 }, (e, stdout, stderr) =>
  res({ stdout, stderr, code: e ? (e.code ?? 1) : 0 })));
const parse = (t) => { try { return JSON.parse(t); } catch { const a=t.indexOf("{"),b=t.lastIndexOf("}"); try{return JSON.parse(t.slice(a,b+1))}catch{return null} } };
const balance = async () => { const r = await run(["wallet","balance","--output","json"]); const j = parse(r.stdout);
  return j?.assets?.find(a=>a.asset==="USDC")?.chains?.find(c=>c.chain==="base")?.amount ?? null; };

let signerCalls = 0;
async function payAnchor() { // the ONLY signer path; called solely on ALLOW in live mode
  signerCalls += 1;
  const r = await run(["session","execute","--url","https://api.anchor-x402.com/v1/price/token",
    "--method","POST","--body",JSON.stringify({symbol:"ETH"}),
    "--idempotency-key",`kiteguard-mandate-${Date.now()}`,"--session-id",sessionId,"--output","json"]);
  const j = parse(r.stdout) ?? parse(r.stderr);
  return { code: r.code, txHash: j?.payment?.transaction_hash ?? j?.x402?.payment_response?.transaction ?? null,
           httpStatus: j?.payment?.status_code ?? j?.x402?.status_code ?? null, response: j };
}

const cases = [
  { name:"sah", invoice:{serviceId:"anchor-x402",serviceName:"anchor-x402 token price",serviceDescription:"token price lookup ETH",amountUsd:0.001,currency:"USDC",recurring:false} },
  { name:"langganan", invoice:{serviceId:"anchor-x402",serviceName:"anchor-x402 premium",serviceDescription:"renews monthly until cancelled",amountUsd:0.001,currency:"USDC",recurring:true} },
  { name:"merchant-baru", invoice:{serviceId:"unknown-merchant",serviceName:"unknown",serviceDescription:"data lookup",amountUsd:0.001,currency:"USDC",recurring:false} },
  { name:"pembelian-kedua", invoice:{serviceId:"anchor-x402",serviceName:"anchor-x402 token price",serviceDescription:"token price lookup ETH",amountUsd:0.001,currency:"USDC",recurring:false} },
];

const state = { purchases: 0, spentUsd: 0 };
const mandateForLog = { ...MANDATE, note: live
  ? "Live run: ALLOW case pays 0.001 USDC via the owner-approved Kite Passport session; BLOCK/QUEUE cases never call the signer."
  : "Dry-run: signer is a mock counter, no payment." };
const log = { kind:"kiteguard.mandate-live-run", mandate: mandateForLog, mode: live?"live":"dry-run",
  startedAt: new Date().toISOString(), balanceBeforeUsdcBase: await balance(), cases: [] };
for (const c of cases) {
  const before = signerCalls;
  const d = decide(c.invoice, state);
  let payment = null;
  if (d.verdict === "ALLOW" && live) { payment = await payAnchor();
    if (payment.txHash) { state.purchases += 1; state.spentUsd += c.invoice.amountUsd; } }
  else if (d.verdict === "ALLOW") { state.purchases += 1; state.spentUsd += c.invoice.amountUsd; payment = { dryRun:true, txHash:null }; }
  log.cases.push({ name:c.name, invoice:c.invoice, verdict:d.verdict, rule:d.rule,
    signerCalled: signerCalls > before, signerCallsTotal: signerCalls, payment, at:new Date().toISOString() });
  console.log(`${c.name}: ${d.verdict} signerCalled=${signerCalls>before} rule=${d.rule}`);
}
log.balanceAfterUsdcBase = await balance();
log.finishedAt = new Date().toISOString();
mkdirSync(here, { recursive:true });
const out = resolve(here, `live-run-log-${log.startedAt.replace(/[:.]/g,"-")}.json`);
writeFileSync(out, JSON.stringify(log,null,2)+"\n");
console.log(`balance ${log.balanceBeforeUsdcBase} -> ${log.balanceAfterUsdcBase}; log ${out}`);
const expect = ["ALLOW","BLOCK","QUEUE","BLOCK"];
if (JSON.stringify(log.cases.map(c=>c.verdict)) !== JSON.stringify(expect)) process.exit(1);
if (log.cases.slice(1).some(c=>c.signerCalled)) process.exit(1);
console.log("ASSERT PASS");
