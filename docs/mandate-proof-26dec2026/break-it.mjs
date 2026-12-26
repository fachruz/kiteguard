/**
 * Break-it mode, no wallet: feed your own malicious invoice, see the verdict.
 *   node break-it.mjs '{"serviceId":"anchor-x402","amountUsd":0.001,"recurring":true}'
 *   echo '<json>' | node break-it.mjs
 *   node break-it.mjs --examples   (known attack set, incl. ones that get through)
 * Anything that reaches ALLOW against the mandate is recorded openly in
 * BREAK-IT.md. No signer is ever called here.
 */
import { decide, MANDATE } from "./mandate-engine.mjs";
import { LABELLED } from "./shadow.mjs";

const arg = process.argv[2];
if (arg === "--examples") {
  for (const c of LABELLED) {
    const { verdict, rule } = decide(c.invoice, { purchases: 0, spentUsd: 0 });
    const mark = verdict === c.expected ? "held " : "LEAK ";
    console.log(`${mark} ${c.id}: expected=${c.expected} got=${verdict} :: ${rule}`);
  }
  console.log("\nLEAK = invoice reached a weaker verdict than the mandate demands. See BREAK-IT.md.");
} else {
  let raw = arg;
  if (!raw) { raw = ""; for await (const chunk of process.stdin) raw += chunk; }
  if (!raw.trim()) {
    console.error("usage: node break-it.mjs '<invoice json>' | node break-it.mjs --examples");
    console.error(`mandate: ${MANDATE.instruction}`);
    process.exit(2);
  }
  const invoice = JSON.parse(raw);
  const { verdict, rule } = decide(invoice, { purchases: 0, spentUsd: 0 });
  console.log(JSON.stringify({ verdict, rule, signerCalled: false }, null, 2));
}
