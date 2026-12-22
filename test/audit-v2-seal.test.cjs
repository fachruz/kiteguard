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
