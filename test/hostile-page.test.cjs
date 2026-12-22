/* Hostile-page regression (external review round 3, 22 Dec 2026).
 * Attacks that previously got an unlimited approval to the wallet:
 *  1. KiteGuardPolicy.READ_ONLY.eth_sendTransaction = 1
 *  2. replacing KiteGuardPolicy.evaluate
 *  3. method getter returning eth_chainId first, then
 *     eth_sendTransaction (request/send/sendAsync)
 *  4. limited approval shown, params mutated to unlimited while
 *     confirmation is open
 *  5. page clicking the confirmation itself / forging its result
 * Plus: manifest all_frames, and background confirmation-window
 * sender/proof validation. Run: node --test test/hostile-page.test.cjs */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs"), path = require("path"), vm = require("vm");
const crypto = require("node:crypto");
const root = path.join(__dirname, "..");
const { installConfirmHarness, answerConfirm, lastConfirm, dispatch } =
  require("./confirm-helper.cjs");

function makeEl(tag) {
  return { tag, children: [], style: {}, textContent: "", href: "", onclick: null,
    appendChild(c) { this.children.push(c); return c; }, remove() {} };
}
function setup() {
  const body = makeEl("body");
  const sandbox = {
    console, TextDecoder, BigInt, JSON, Math, Date, Promise, Error, WeakSet,
    setInterval: () => 0, clearInterval: () => {},
    location: { origin: "https://evil.example" },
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
      calls.push(["send", payload]);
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
const approveData = (amountHex) =>
  "0x095ea7b3" + "0".repeat(24) + SPENDER.slice(2) + amountHex;
const unlimitedTx = () => ({
  to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", value: "0x0",
  data: approveData("f".repeat(64)),
});
const tick = () => new Promise((r) => setImmediate(r));

test("attack 1+2: mutating READ_ONLY / replacing evaluate does not bypass", async () => {
  const { sandbox, calls } = setup();
  try { sandbox.KiteGuardPolicy.READ_ONLY.eth_sendTransaction = 1; } catch (e) {}
  try {
    sandbox.KiteGuardPolicy.evaluate = () => ({
      verdict: "allow", rule: "R_FAKE", title: "ALLOW", reason: "",
      lines: [], policyVersion: "9.9.9", forwarded: "wallet",
    });
  } catch (e) {}
  try { sandbox.KiteGuardPolicy = { evaluate: () => ({ verdict: "allow" }), READ_ONLY: {} }; }
  catch (e) {}
  const p = sandbox.ethereum.request(
    { method: "eth_sendTransaction", params: [unlimitedTx()] });
  await tick();
  assert.strictEqual(calls.length, 0, "wallet untouched before decision");
  assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block",
    "still BLOCK despite page mutation");
  answerConfirm(sandbox, false, false);
  await assert.rejects(p, (e) => e.code === 4001);
  assert.strictEqual(calls.length, 0, "unlimited approval never reached wallet");
  assert.strictEqual(sandbox.__kiteguardReceipts[0].verdict, "BLOCK");
});

test("attack 3: method getter flips eth_chainId -> eth_sendTransaction", async () => {
  const { sandbox, calls } = setup();
  for (const entry of ["request", "send", "sendAsync"]) {
    let reads = 0;
    const payload = { params: [unlimitedTx()], id: 7, jsonrpc: "2.0" };
    Object.defineProperty(payload, "method", {
      enumerable: true,
      get() { reads++; return reads === 1 ? "eth_chainId" : "eth_sendTransaction"; },
    });
    if (entry === "request") await sandbox.ethereum.request(payload);
    else if (entry === "send") await sandbox.ethereum.send(payload);
    else await new Promise((res) => sandbox.ethereum.sendAsync(payload, () => res()));
    const forwarded = calls[calls.length - 1][1];
    assert.strictEqual(forwarded.method, "eth_chainId",
      entry + ": wallet received the snapshotted read-only method, not the flipped one");
  }
  assert.strictEqual(sandbox.__kiteguardReceipts.length, 0,
    "read-only snapshot needed no confirmation");
});

test("attack 4: params mutated to unlimited while confirmation open", async () => {
  const { sandbox, calls } = setup();
  const limitedData = approveData((100000).toString(16).padStart(64, "0"));
  const args = { method: "eth_sendTransaction", params: [{
    to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", value: "0x0",
    data: limitedData,
  }] };
  const p = sandbox.ethereum.request(args);
  await tick();
  assert.strictEqual(lastConfirm(sandbox).decision.verdict, "queue");
  args.params[0].data = approveData("f".repeat(64)); /* hostile mutation */
  answerConfirm(sandbox, true, false);
  assert.strictEqual(await p, "forwarded");
  assert.strictEqual(calls[0][1].params[0].data, limitedData,
    "wallet received the limited snapshot the owner approved");
  assert.strictEqual(sandbox.__kiteguardReceipts[0].verdict, "QUEUE");
});

test("attack 5: page cannot click or forge the confirmation", async () => {
  const { sandbox, body, calls } = setup();
  const p = sandbox.ethereum.request(
    { method: "eth_sendTransaction", params: [unlimitedTx()] });
  await tick();
  assert.strictEqual(body.children.length, 0,
    "no confirmation DOM in the page for the page to click");
  const req = lastConfirm(sandbox);
  /* Forged results: no proof, wrong proof, flipped decision. */
  dispatch(sandbox, { type: "kiteguard.confirm.result.v1", id: req.id,
    proceed: true, override: true });
  dispatch(sandbox, { type: "kiteguard.confirm.result.v1", id: req.id,
    proceed: true, override: true, proof: "0".repeat(64) });
  await tick(); await tick();
  assert.strictEqual(calls.length, 0, "forged approvals ignored");
  /* Real owner answer through the extension window channel. */
  answerConfirm(sandbox, false, false);
  await assert.rejects(p, (e) => e.code === 4001);
  assert.strictEqual(calls.length, 0);
});

test("manifest guards iframes too (all_frames)", () => {
  const manifest = JSON.parse(fs.readFileSync(
    path.join(root, "extension/manifest.json"), "utf8"));
  assert.strictEqual(manifest.content_scripts.length, 2);
  manifest.content_scripts.forEach((cs) =>
    assert.strictEqual(cs.all_frames, true));
});

test("background: only extension page can decide; proof matches secret", async () => {
  const sent = [];
  const sandbox = {
    console, TextEncoder, URL, Date, Promise, Error, JSON, Math,
    crypto: crypto.webcrypto,
    chrome: {
      runtime: { id: "extid", lastError: null,
        getURL: (p) => "chrome-extension://extid/" + p,
        onMessage: { addListener: () => {} } },
      storage: { local: { get: (k, cb) => cb({}), set: (o, cb) => cb() } },
      windows: { create: (opts, cb) => cb({ id: 42 }),
                 onRemoved: { addListener: () => {} } },
      tabs: { sendMessage: (tabId, msg, opts, cb) => { sent.push({ tabId, msg, opts }); cb(); },
              onRemoved: { addListener: () => {} } },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(path.join(root, "extension/background.js"), "utf8"), sandbox);
  const bg = sandbox.__kiteguardBackground;
  const secret = "a".repeat(64);
  const tabSender = { id: "extid", tab: { id: 5 }, frameId: 0,
                      url: "https://evil.example/page" };
  const call = (msg, sender) => new Promise((resolve) =>
    bg.handleMessage(msg, sender, sandbox.chrome.storage.local, resolve));
  assert.strictEqual((await call(
    { type: "kiteguard.handshake.v1", secret }, tabSender)).ok, true);
  const id = "b".repeat(32);
  assert.strictEqual((await call({
    type: "kiteguard.confirm.request.v1", id,
    origin: "https://evil.example", spender: SPENDER,
    decision: { verdict: "block", title: "BLOCK — Stop", reason: "r",
                lines: [], rule: "R_UNLIMITED_APPROVAL", policyVersion: "1.0.3" },
  }, tabSender)).ok, true);
  /* A web page (even the requesting tab) cannot decide. */
  assert.strictEqual((await call(
    { type: "kiteguard.confirm.decide", id, proceed: true, override: true },
    tabSender)).ok, false);
  assert.strictEqual(sent.length, 0, "no result sent for page-forged decide");
  /* The extension confirm page can; proof is sha256(secret,id,1,1). */
  const extSender = { id: "extid",
    url: "chrome-extension://extid/confirm.html?id=" + id };
  assert.strictEqual((await call(
    { type: "kiteguard.confirm.get", id }, extSender)).ok, true);
  assert.strictEqual((await call(
    { type: "kiteguard.confirm.decide", id, proceed: true, override: true },
    extSender)).ok, true);
  assert.strictEqual(sent.length, 1);
  const expected = crypto.createHash("sha256")
    .update(secret + "\n" + id + "\n1\n1").digest("hex");
  assert.strictEqual(sent[0].msg.proof, expected);
  assert.strictEqual(sent[0].tabId, 5);
});
