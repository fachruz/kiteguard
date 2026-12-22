/* Legacy bypass regression (external review, 22 Dec 2026): injected.js
 * used to wrap only provider.request, so send(eth_sendTransaction) and
 * sendAsync(eth_sign) reached the wallet with no popup and no receipt.
 * These tests prove both legacy entry points now go through the same
 * policy popup + receipt, and never reach the original provider
 * without a decision. Run: node --test test/extension-legacy.test.cjs */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs"), path = require("path"), vm = require("vm");
const root = path.join(__dirname, "..");
const { installConfirmHarness, answerConfirm, lastConfirm } = require("./confirm-helper.cjs");

function makeEl(tag) {
  return { tag, children: [], style: {}, textContent: "", href: "", onclick: null,
    appendChild(c) { this.children.push(c); return c; }, remove() { this.removed = true; } };
}
function findAll(el, pred, out) {
  out = out || [];
  if (pred(el)) out.push(el);
  (el.children || []).forEach((c) => findAll(c, pred, out));
  return out;
}
function setup() {
  const body = makeEl("body");
  const sandbox = {
    console, TextDecoder, BigInt, JSON, Math, Date, Promise, Error, WeakSet,
    setInterval: () => 0, clearInterval: () => {},
    location: { origin: "https://pancakeswap.finance" },
    document: { createElement: makeEl, body, documentElement: body },
  };
  sandbox.window = sandbox;
  installConfirmHarness(sandbox);
  vm.createContext(sandbox);
  sandbox.__vmWindow = vm.runInContext("window", sandbox);
  vm.runInContext(fs.readFileSync(path.join(root, "extension/policy.js"), "utf8"), sandbox);
  const calls = [];
  sandbox.ethereum = {
    request: (args) => { calls.push(["request", args]); return Promise.resolve("forwarded"); },
    send: function (payload, callback) {
      calls.push(["send", payload, callback]);
      if (typeof callback === "function") callback(null, { result: "sent" });
      return { result: "sent" };
    },
    sendAsync: function (payload, callback) {
      calls.push(["sendAsync", payload]);
      callback(null, { result: "sent-async" });
    },
  };
  vm.runInContext(fs.readFileSync(path.join(root, "extension/injected.js"), "utf8"), sandbox);
  return { sandbox, body, calls };
}
const SPENDER = "0x2f6841c0b5a0f1e2d3c4b5a69788776655449acff7".slice(0, 42);
const unlimitedTx = () => ({
  to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", value: "0x0",
  data: "0x095ea7b3" + "0".repeat(24) + SPENDER.slice(2) + "f".repeat(64),
});
const tick = () => new Promise((r) => setImmediate(r));

test("send(eth_sendTransaction unlimited) BLOCKs: popup, receipt, provider untouched", async () => {
  const { sandbox, body, calls } = setup();
  const payload = { method: "eth_sendTransaction", params: [unlimitedTx()], id: 1, jsonrpc: "2.0" };
  const p = sandbox.ethereum.send(payload);
  await tick();
  assert.strictEqual(calls.length, 0, "original send not called before decision");
  assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block");
  answerConfirm(sandbox, false, false);
  await assert.rejects(p, (e) => e.code === 4001);
  assert.strictEqual(calls.length, 0, "blocked legacy send never reached provider");
  assert.strictEqual(sandbox.__kiteguardReceipts.length, 1);
  assert.strictEqual(sandbox.__kiteguardReceipts[0].verdict, "BLOCK");
  assert.strictEqual(sandbox.__kiteguardReceipts[0].method, "eth_sendTransaction");
});

test("sendAsync(eth_sign) BLOCKs via callback error, provider untouched", async () => {
  const { sandbox, body, calls } = setup();
  const payload = { method: "eth_sign", params: ["0x" + "a".repeat(40), "0xdead"], id: 2, jsonrpc: "2.0" };
  const done = new Promise((resolve) => {
    sandbox.ethereum.sendAsync(payload, (err, res) => resolve({ err, res }));
  });
  await tick();
  assert.strictEqual(calls.length, 0, "original sendAsync not called before decision");
  assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block");
  answerConfirm(sandbox, false, false);
  const { err } = await done;
  assert(err && err.code === 4001, "callback receives 4001 rejection");
  assert.strictEqual(calls.length, 0, "blocked legacy sendAsync never reached provider");
  assert.strictEqual(sandbox.__kiteguardReceipts[0].method, "eth_sign");
  assert.strictEqual(sandbox.__kiteguardReceipts[0].verdict, "BLOCK");
});

test("send QUEUE continue forwards snapshot once; reject forwards never", async () => {
  const { sandbox, body, calls } = setup();
  const limited = { method: "eth_sendTransaction", id: 3, jsonrpc: "2.0", params: [{
    to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", value: "0x0",
    data: "0x095ea7b3" + "0".repeat(24) + SPENDER.slice(2) + (100000).toString(16).padStart(64, "0"),
  }] };
  const p = sandbox.ethereum.send(limited);
  await tick();
  answerConfirm(sandbox, true, false);
  await p;
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(JSON.stringify(calls[0][1]), JSON.stringify(limited), "snapshotted payload forwarded, deep-equal");
  assert.notStrictEqual(calls[0][1], limited, "forwarded object is the snapshot, not the page object");
  const p2 = sandbox.ethereum.send(limited);
  await tick();
  answerConfirm(sandbox, false, false);
  await assert.rejects(p2, (e) => e.code === 4001);
  assert.strictEqual(calls.length, 1, "rejected QUEUE not forwarded");
  assert.strictEqual(sandbox.__kiteguardReceipts.length, 2);
});

test("sendAsync batch with one dangerous call is stopped as a batch", async () => {
  const { sandbox, body, calls } = setup();
  const batch = [
    { method: "eth_blockNumber", params: [], id: 4, jsonrpc: "2.0" },
    { method: "eth_sendTransaction", params: [unlimitedTx()], id: 5, jsonrpc: "2.0" },
  ];
  const done = new Promise((resolve) => {
    sandbox.ethereum.sendAsync(batch, (err, res) => resolve({ err, res }));
  });
  await tick();
  assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block");
  answerConfirm(sandbox, false, false);
  const { err } = await done;
  assert(err && err.code === 4001);
  assert.strictEqual(calls.length, 0, "batch never reached provider");
});

test("read-only legacy calls pass straight through, no popup or receipt", async () => {
  const { sandbox, body, calls } = setup();
  const before = body.children.length;
  const res = sandbox.ethereum.send({ method: "eth_blockNumber", params: [], id: 6, jsonrpc: "2.0" });
  assert.strictEqual(res.result, "sent");
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(body.children.length, before, "no popup");
  assert.strictEqual(sandbox.__kiteguardReceipts.length, 0, "no receipt");
});
