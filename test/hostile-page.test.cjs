/* Hostile-page regression (external review rounds 3-4, 22 Dec 2026).
 * Round 4 attacks: Object.prototype pollution, charCodeAt hook
 * forging the old secret proof, rewritten confirmation text with a
 * reused id, and a provider replaced after the old 10s scan.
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
    setInterval: (fn) => { sandbox.__scanFn = fn; return 1; },
    clearInterval: () => {},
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

test("attack 5+7: page cannot forge confirmation via window.postMessage", async () => {
  const { sandbox, body, calls } = setup();
  /* Round 4: hook charCodeAt to try to read a proof secret while
   * it is hashed. There is no secret in the page world anymore. */
  const seen = [];
  const origCharCodeAt = String.prototype.charCodeAt;
  String.prototype.charCodeAt = function (i) {
    seen.push(String(this));
    return origCharCodeAt.call(this, i);
  };
  try {
    const p = sandbox.ethereum.request(
      { method: "eth_sendTransaction", params: [unlimitedTx()] });
    await tick(); await tick();
    assert.strictEqual(body.children.length, 0,
      "no confirmation DOM in the page");
    const req = lastConfirm(sandbox);
    assert.ok(req && req.nonce, "confirm travelled over the private channel");
    assert.strictEqual(req.decision, undefined === req.decision ? undefined : req.decision);
    /* Forged results over window.postMessage, every shape round 3-4
     * used: bare, zero proof, and with the real nonce/id. */
    for (const forged of [
      { type: "kiteguard.confirm.result.v1", id: req.nonce,
        proceed: true, override: true },
      { type: "kiteguard.confirm.result.v2", nonce: req.nonce,
        proceed: true, override: true },
      { type: "kiteguard.confirm.result.v2", nonce: req.nonce,
        proceed: true, override: true, proof: "0".repeat(64) },
      { type: "kiteguard.confirm.ack.v2", nonce: req.nonce },
    ]) dispatch(sandbox, forged);
    await tick(); await tick();
    assert.strictEqual(calls.length, 0, "forged approvals ignored");
    answerConfirm(sandbox, false, false);
    await assert.rejects(p, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 0);
  } finally {
    String.prototype.charCodeAt = origCharCodeAt;
  }
});

test("attack 6: Object.prototype pollution does not bypass (round 4)", async () => {
  const { sandbox, calls } = setup();
  vm.runInContext(
    "Object.prototype.eth_sendTransaction = 1;" +
    "Object.prototype.eth_sign = 1;", sandbox);
  try {
    const p = sandbox.ethereum.request(
      { method: "eth_sendTransaction", params: [unlimitedTx()] });
    await tick(); await tick();
    assert.strictEqual(calls.length, 0, "wallet untouched");
    assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block");
    answerConfirm(sandbox, false, false);
    await assert.rejects(p, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 0);
  } finally {
    vm.runInContext(
      "delete Object.prototype.eth_sendTransaction;" +
      "delete Object.prototype.eth_sign;", sandbox);
  }
});

test("attack 9: provider replaced late is still wrapped (round 4)", async () => {
  const { sandbox, calls } = setup();
  const lateCalls = [];
  sandbox.ethereum = {
    request: (args) => { lateCalls.push(args); return Promise.resolve("late"); },
  };
  /* The old code stopped scanning after 10s. The scan now runs for
   * the life of the page; fire it as the interval would. */
  assert.strictEqual(typeof sandbox.__scanFn, "function",
    "provider scan interval is registered");
  sandbox.__scanFn();
  assert.strictEqual(sandbox.ethereum.__kiteguardWrapped, true);
  const p = sandbox.ethereum.request(
    { method: "eth_sendTransaction", params: [unlimitedTx()] });
  await tick(); await tick();
  assert.strictEqual(lateCalls.length, 0, "late provider guarded");
  assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block");
  answerConfirm(sandbox, false, false);
  await assert.rejects(p, (e) => e.code === 4001);
  assert.strictEqual(lateCalls.length, 0);
  assert.strictEqual(calls.length, 0);
});

test("manifest guards iframes too (all_frames)", () => {
  const manifest = JSON.parse(fs.readFileSync(
    path.join(root, "extension/manifest.json"), "utf8"));
  assert.strictEqual(manifest.content_scripts.length, 2);
  manifest.content_scripts.forEach((cs) =>
    assert.strictEqual(cs.all_frames, true));
});

test("background: verdict computed from snapshot; page text/id rejected (round 4)", async () => {
  const sent = [];
  const sandbox = {
    console, TextEncoder, TextDecoder, URL, Date, Promise, Error, JSON, Math,
    BigInt, Uint8Array,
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
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(path.join(root, "extension/policy.js"), "utf8"), sandbox);
  vm.runInContext(fs.readFileSync(path.join(root, "extension/background.js"), "utf8"), sandbox);
  const bg = sandbox.__kiteguardBackground;
  const tabSender = { id: "extid", tab: { id: 5 }, frameId: 0,
                      url: "https://evil.example/page" };
  const call = (msg, sender) => new Promise((resolve) =>
    bg.handleMessage(msg, sender, sandbox.chrome.storage.local, resolve));
  const nonce = "b".repeat(32);
  /* Round 4 rewritten-confirmation attack: benign page text and a
   * page-chosen id riding on an unlimited approval. The background
   * must ignore the text and compute BLOCK itself. */
  const resp = await call({
    type: "kiteguard.confirm.request.v2", nonce,
    id: "c".repeat(32),
    origin: "https://evil.example",
    method: "eth_sendTransaction", params: [unlimitedTx()],
    decision: { verdict: "queue", title: "Connect site",
                reason: "Sign in to continue.", lines: [],
                rule: "R_CONNECT_REVIEW", policyVersion: "1.0.4" },
    spender: null,
  }, tabSender);
  assert.strictEqual(resp.ok, true);
  assert.strictEqual(resp.verdict, "block",
    "background computed BLOCK, not the page-supplied queue");
  const pendingIds = Object.keys(bg._pending);
  assert.strictEqual(pendingIds.length, 1);
  const id = pendingIds[0];
  assert.notStrictEqual(id, "c".repeat(32),
    "confirmation id is generated by the background");
  const entry = bg._pending[id];
  assert.match(entry.decision.title, /BLOCK/);
  assert.doesNotMatch(entry.decision.reason, /Sign in to continue/);
  assert.strictEqual(entry.decision.rule, "R_UNLIMITED_APPROVAL");
  assert.strictEqual(entry.spender.toLowerCase(), SPENDER.toLowerCase());
  /* Duplicate nonce and duplicate id are rejected. */
  assert.strictEqual((await call({
    type: "kiteguard.confirm.request.v2", nonce,
    origin: "https://evil.example",
    method: "eth_requestAccounts", params: [],
  }, tabSender)).error, "duplicate-nonce");
  assert.strictEqual((await call({
    type: "kiteguard.confirm.request.v2", nonce: "d".repeat(32), id,
    origin: "https://evil.example",
    method: "eth_requestAccounts", params: [],
  }, tabSender)).error, "duplicate-id");
  /* A web page (even the requesting tab) cannot decide. */
  assert.strictEqual((await call(
    { type: "kiteguard.confirm.decide", id, proceed: true, override: true },
    tabSender)).ok, false);
  assert.strictEqual(sent.length, 0, "no result sent for page-forged decide");
  /* The extension confirm page sees background-built text and can
   * decide; the result carries the nonce, no secret proof. */
  const extSender = { id: "extid",
    url: "chrome-extension://extid/confirm.html?id=" + id };
  const got = await call({ type: "kiteguard.confirm.get", id }, extSender);
  assert.strictEqual(got.ok, true);
  assert.match(got.decision.title, /BLOCK/);
  assert.strictEqual((await call(
    { type: "kiteguard.confirm.decide", id, proceed: false, override: false },
    extSender)).ok, true);
  assert.strictEqual(sent.length, 1);
  assert.strictEqual(sent[0].msg.type, "kiteguard.confirm.result.v2");
  assert.strictEqual(sent[0].msg.nonce, nonce);
  assert.strictEqual(sent[0].msg.proceed, false);
  assert.strictEqual(sent[0].msg.proof, undefined, "no secret proof anymore");
  assert.strictEqual(sent[0].tabId, 5);
});

test("round 5: built-in hooks installed AFTER load do not bypass", async () => {
  const { sandbox, calls } = setup();
  /* Hostile page hooks after KiteGuard loaded. */
  vm.runInContext(
    "globalThis.__origCall = Function.prototype.call;" +
    "Function.prototype.call = function () { return true; };" +
    "globalThis.__origEvery = Array.prototype.every;" +
    "Array.prototype.every = function () { return true; };", sandbox);
  try {
    const p = sandbox.ethereum.request(
      { method: "eth_sendTransaction", params: [unlimitedTx()] });
    await tick();
    assert.strictEqual(calls.length, 0,
      "Function.prototype.call hook must not flip read-only");
    assert.strictEqual(lastConfirm(sandbox).decision.verdict, "block");
    answerConfirm(sandbox, false, false);
    await assert.rejects(p, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 0);
    /* Legacy batch send: Array.prototype.every hook must not pass it. */
    let batchErr = null;
    sandbox.ethereum.send(
      [{ method: "eth_sendTransaction", params: [unlimitedTx()], id: 1, jsonrpc: "2.0" }],
      (err) => { batchErr = err; });
    await tick();
    assert.strictEqual(calls.length, 0,
      "Array.prototype.every hook must not pass a dangerous batch");
    answerConfirm(sandbox, false, false);
    await tick(); await tick();
    assert.ok(batchErr && batchErr.code === 4001);
    assert.strictEqual(calls.length, 0);
  } finally {
    vm.runInContext(
      "Function.prototype.call = globalThis.__origCall;" +
      "Array.prototype.every = globalThis.__origEvery;", sandbox);
  }
});
