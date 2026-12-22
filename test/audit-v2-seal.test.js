/* Reproduces the OpenServ audit graph v2 head hash from the exact
 * 5 QUEUE receipts of 22 Dec 2026. Run: node --test test/audit-v2-seal.test.js */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { sealReceipts, integrityVerdict } = require("../graphs/audit-v2-seal.js");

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
  assert.strictEqual(integrityVerdict(seal, RECEIPTS), "INTACT");
});

test("editing one receipt breaks the head hash", () => {
  const tampered = JSON.parse(JSON.stringify(RECEIPTS));
  tampered[4].data.verdict = "ALLOW";
  assert.notStrictEqual(sealReceipts(tampered).headHash,
    "ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b");
});
