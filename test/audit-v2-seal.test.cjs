/* Reproduces the OpenServ audit graph v2 head hash from the exact
 * 5 QUEUE receipts of 22 Dec 2026. Run: node --test test/audit-v2-seal.test.cjs */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { sealReceipts, verifyReceipts } = require("../graphs/audit-v2-seal.cjs");

const HEAD = "ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b";
const RECEIPTS = [
  ["2026-12-22T04:39:11.511Z", "metamask_getProviderState", "R_UNKNOWN_METHOD", null],
  ["2026-12-22T04:39:28.767Z", "eth_requestAccounts", "R_CONNECT_REVIEW", null],
  ["2026-12-22T04:39:34.785Z", "wallet_switchEthereumChain", "R_WALLET_SETTING_REVIEW", null],
  ["2026-12-22T04:40:25.024Z", "wallet_watchAsset", "R_WALLET_SETTING_REVIEW", null],
  ["2026-12-22T04:44:33.030Z", "eth_sendTransaction", "R_CONTRACT_CALL_REVIEW",
   "0x2f68417a18da681589f4ea64b9cc9839209acff7"],
].map(([ts, method, rule, spender]) => ({
  ts, step: method, rule, explanation: "QUEUE continue",
  data: { action: "continue", method, origin: "https://pancake.xyz",
          override: false, policyVersion: "1.0.1", spender, verdict: "QUEUE" },
}));

test("audit v2 seal reproduces the OpenServ head hash ceda04be…", () => {
  const seal = sealReceipts(RECEIPTS);
  assert.strictEqual(seal.headHash,
    "ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b");
  assert.strictEqual(seal.hashVerificationFailed, false);
  assert.strictEqual(verifyReceipts(RECEIPTS, HEAD).verdict, "INTACT");
});

test("editing one receipt breaks the head hash", () => {
  const tampered = JSON.parse(JSON.stringify(RECEIPTS));
  tampered[4].data.verdict = "ALLOW";
  assert.notStrictEqual(sealReceipts(tampered).headHash,
    "ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b");
});

test("flat extension export receipts reproduce the same head", () => {
  const flat = RECEIPTS.map((r) => ({
    verdict: r.data.verdict, action: r.data.action, override: r.data.override,
    rule: r.rule, policyVersion: r.data.policyVersion, timestamp: r.ts,
    origin: r.data.origin, spender: r.data.spender, method: r.data.method,
  }));
  assert.strictEqual(sealReceipts(flat).headHash, HEAD);
  assert.strictEqual(verifyReceipts(flat, HEAD).verdict, "INTACT");
});

test("no expected head, empty, garbage, and mismatch are TAMPERED, never INTACT", () => {
  assert.strictEqual(verifyReceipts(RECEIPTS).verdict, "TAMPERED");
  assert.strictEqual(verifyReceipts(RECEIPTS, "not-a-hash").verdict, "TAMPERED");
  assert.strictEqual(verifyReceipts([], HEAD).verdict, "TAMPERED");
  assert.strictEqual(verifyReceipts([{ garbage: true }], HEAD).verdict, "TAMPERED");
  assert.strictEqual(verifyReceipts("nope", HEAD).verdict, "TAMPERED");
  const edited = JSON.parse(JSON.stringify(RECEIPTS));
  edited[4].data.action = "reject";
  const out = verifyReceipts(edited, HEAD);
  assert.strictEqual(out.verdict, "TAMPERED");
  assert.strictEqual(out.hashVerificationFailed, true);
});

test("unknown fields and wrapper/data conflicts are rejected (round 3)", () => {
  const { execFileSync } = require("node:child_process");
  const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
  const flat = RECEIPTS.map((r) => ({
    verdict: r.data.verdict, action: r.data.action, override: r.data.override,
    rule: r.rule, policyVersion: r.data.policyVersion, timestamp: r.ts,
    origin: r.data.origin, spender: r.data.spender, method: r.data.method,
  }));
  for (const extra of [{ txHash: "0x" + "1".repeat(64) }, { value: "100" }]) {
    const withExtra = JSON.parse(JSON.stringify(flat));
    Object.assign(withExtra[0], extra);
    assert.strictEqual(verifyReceipts(withExtra, HEAD).verdict, "TAMPERED",
      "added " + Object.keys(extra)[0] + " must not ride along unhashed");
  }
  const wrappedExtra = JSON.parse(JSON.stringify(RECEIPTS));
  wrappedExtra[0].data.txHash = "0x" + "2".repeat(64);
  assert.strictEqual(verifyReceipts(wrappedExtra, HEAD).verdict, "TAMPERED");
  const conflict = JSON.parse(JSON.stringify(RECEIPTS));
  conflict[0].verdict = "BLOCK"; /* top-level BLOCK over data QUEUE */
  assert.strictEqual(verifyReceipts(conflict, HEAD).verdict, "TAMPERED");
  const ruleConflict = JSON.parse(JSON.stringify(RECEIPTS));
  ruleConflict[0].data.rule = "R_OTHER";
  assert.strictEqual(verifyReceipts(ruleConflict, HEAD).verdict, "TAMPERED");
  const stepConflict = JSON.parse(JSON.stringify(RECEIPTS));
  stepConflict[0].step = "eth_sendTransaction";
  assert.strictEqual(verifyReceipts(stepConflict, HEAD).verdict, "TAMPERED");

  /* CLI: expected head inside the package is never a fallback. */
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kg-seal-"));
  const edited = JSON.parse(JSON.stringify(flat));
  edited[0].action = "reject";
  const editedHead = sealReceipts(edited).headHash;
  const pkgPath = path.join(dir, "pkg.json");
  fs.writeFileSync(pkgPath, JSON.stringify(
    { receipts: edited, expectedHead: editedHead, headHash: editedHead }));
  let out = "", code = 0;
  try {
    out = execFileSync(process.execPath,
      [path.join(__dirname, "..", "graphs", "audit-v2-seal.cjs"), pkgPath],
      { encoding: "utf8" });
  } catch (e) { code = e.status; out = e.stdout || ""; }
  assert.strictEqual(code, 1, "CLI without external head must fail");
  assert.match(out, /TAMPERED/);
  /* Same package with the published head from outside: mismatch. */
  code = 0;
  try {
    out = execFileSync(process.execPath,
      [path.join(__dirname, "..", "graphs", "audit-v2-seal.cjs"), pkgPath, HEAD],
      { encoding: "utf8" });
  } catch (e) { code = e.status; out = e.stdout || ""; }
  assert.strictEqual(code, 1);
  assert.match(out, /unknown-package-field:expectedHead/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("package order is canonicalized; timestamp edits break the seal", () => {
  const shuffled = [...RECEIPTS].reverse();
  assert.strictEqual(sealReceipts(shuffled).headHash, HEAD,
    "chronological canonicalization: package order is not proof");
  const retimed = JSON.parse(JSON.stringify(RECEIPTS));
  retimed[0].ts = "2026-12-22T04:39:12.511Z";
  assert.notStrictEqual(sealReceipts(retimed).headHash, HEAD);
});

test("unknown top-level fields and duplicate JSON keys rejected (round 4)", () => {
  const { verifyPackageText } = require("../graphs/audit-v2-seal.cjs");
  const flat = RECEIPTS.map((r) => ({
    verdict: r.data.verdict, action: r.data.action, override: r.data.override,
    rule: r.rule, policyVersion: r.data.policyVersion, timestamp: r.ts,
    origin: r.data.origin, spender: r.data.spender, method: r.data.method,
  }));
  const goodPkg = JSON.stringify(
    { kind: "kiteguard.receipt-seal-package", version: 1, receipts: flat });
  assert.strictEqual(verifyPackageText(goodPkg, HEAD).verdict, "INTACT");
  for (const extra of [{ txHash: "0x" + "3".repeat(64) },
                       { note2: "swap confirmed" },
                       { expectedHead: HEAD }]) {
    const pkg = JSON.stringify(Object.assign(
      { kind: "kiteguard.receipt-seal-package", version: 1, receipts: flat },
      extra));
    const out = verifyPackageText(pkg, HEAD);
    assert.strictEqual(out.verdict, "TAMPERED",
      "top-level " + Object.keys(extra)[0] + " must be rejected");
    assert.match(out.rule, /unknown-package-field/);
  }
  /* Duplicated verdict key: JSON.parse would keep the last one. */
  const dup = goodPkg.replace('"verdict":"QUEUE"',
    '"verdict":"BLOCK","verdict":"QUEUE"');
  const dupOut = verifyPackageText(dup, HEAD);
  assert.strictEqual(dupOut.verdict, "TAMPERED");
  assert.match(dupOut.rule, /duplicate-json-key:verdict/);
  const dupTop = '{"receipts":' + JSON.stringify(flat) +
    ',"receipts":' + JSON.stringify(flat) + "}";
  assert.match(verifyPackageText(dupTop, HEAD).rule,
    /duplicate-json-key:receipts/);
});

test("__proto__ rejected at any level; note is unsealed metadata (round 5)", () => {
  const { verifyPackageText } = require("../graphs/audit-v2-seal.cjs");
  const flat = RECEIPTS.map((r) => ({
    verdict: r.data.verdict, action: r.data.action, override: r.data.override,
    rule: r.rule, policyVersion: r.data.policyVersion, timestamp: r.ts,
    origin: r.data.origin, spender: r.data.spender, method: r.data.method,
  }));
  const receiptsJson = JSON.stringify(flat);
  const topProto = '{"__proto__":{"txHash":"0x' + "4".repeat(64) +
    '"},"receipts":' + receiptsJson + "}";
  const topOut = verifyPackageText(topProto, HEAD);
  assert.strictEqual(topOut.verdict, "TAMPERED");
  assert.match(topOut.rule, /unknown-package-field:__proto__/);
  const receiptProto = '{"receipts":[' +
    JSON.stringify(flat[0]).slice(0, -1) +
    ',"__proto__":{"txHash":"0x' + "5".repeat(64) + '"}},' +
    flat.slice(1).map((r) => JSON.stringify(r)).join(",") + "]}";
  assert.strictEqual(verifyPackageText(receiptProto, HEAD).verdict, "TAMPERED",
    "__proto__ inside a receipt must not ride along");
  /* Editing note keeps INTACT but is labelled unsealed. */
  const noted = JSON.stringify({ kind: "kiteguard.receipt-seal-package",
    version: 1, note: "Swap confirmed on Base", receipts: flat });
  const notedOut = verifyPackageText(noted, HEAD);
  assert.strictEqual(notedOut.verdict, "INTACT");
  assert.strictEqual(notedOut.unsealedMetadata.note, "Swap confirmed on Base");
  assert.match(notedOut.unsealedMetadataWarning, /not hashed/);
});
