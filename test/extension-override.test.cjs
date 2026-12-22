/* Override two-step test: BLOCK default never forwards; only the
 * extension-window two-step override ("I understand the risk" ->
 * second warning -> "Continue anyway", answered here through the
 * private document_start channel) forwards the snapshotted request,
 * and logs a local receipt. No confirmation DOM exists in the page.
 * Run: node test/extension-override.test.cjs */
"use strict";
const fs = require("fs"), path = require("path"), vm = require("vm"), assert = require("assert");
const root = path.join(__dirname, "..");
const { installConfirmHarness, answerConfirm, lastConfirm, receiptsPosted } = require("./confirm-helper.cjs");

function makeEl(tag) {
  return {
    tag, children: [], style: {}, textContent: "", href: "", onclick: null,
    appendChild(c) { this.children.push(c); return c; },
    remove() { this.removed = true; },
  };
}
function findAll(el, pred, out) {
  out = out || [];
  if (pred(el)) out.push(el);
  (el.children || []).forEach((c) => findAll(c, pred, out));
  return out;
}

function setup() {
  const store = {};
  const body = makeEl("body");
  const sandbox = {
    console, TextDecoder, BigInt, JSON, Math, Date, Promise, Error, WeakSet,
    setInterval: () => 0, clearInterval: () => {},
    location: { origin: "https://pancakeswap.finance" },
    localStorage: {
      getItem: (k) => (k in store ? store[k] : null),
      setItem: (k, v) => { store[k] = String(v); },
    },
    document: { createElement: makeEl, body, documentElement: body },
  };
  sandbox.window = sandbox;
  installConfirmHarness(sandbox);
  vm.createContext(sandbox);
  sandbox.__vmWindow = vm.runInContext("window", sandbox);
  vm.runInContext(fs.readFileSync(path.join(root, "extension/policy.js"), "utf8"), sandbox);
  const calls = [];
  sandbox.ethereum = {
    request: (args) => { calls.push(args); return Promise.resolve("forwarded"); },
  };
  vm.runInContext(fs.readFileSync(path.join(root, "extension/injected.js"), "utf8"), sandbox);
  return { sandbox, body, calls, store };
}

const SPENDER = "0x2f6841c0b5a0f1e2d3c4b5a69788776655449acff7".slice(0, 42);
const unlimitedApprove = () => ({
  method: "eth_sendTransaction",
  params: [{
    to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    value: "0x0",
    data: "0x095ea7b3" + "0".repeat(24) + SPENDER.slice(2) + "f".repeat(64),
  }],
});
const tick = () => new Promise((r) => setImmediate(r));
function popupButtons(body) {
  const host = body.children[body.children.length - 1];
  return findAll(host, (e) => e.tag === "button" || e.tag === "a");
}
const byText = (els, t) => els.find((e) => e.textContent === t);

(async () => {
  let passed = 0;
  const ok = (name) => { passed++; console.log("ok - " + name); };

  // 1. BLOCK + Close: never forwarded, no receipt.
  {
    const { sandbox, body, calls } = setup();
    const p = sandbox.ethereum.request(unlimitedApprove());
    await tick();
    const req = lastConfirm(sandbox);
    assert(req && req.decision.verdict === "block", "BLOCK confirm requested from extension window");
    assert.strictEqual(body.children.length, 0, "no confirmation DOM in the page to click");
    answerConfirm(sandbox, false, false);
    await assert.rejects(p, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 0, "blocked request not forwarded");
    assert.strictEqual(sandbox.__kiteguardReceipts.length, 1, "BLOCK close still records a receipt");
    assert.strictEqual(sandbox.__kiteguardReceipts[0].action, "blocked");
    assert.strictEqual(sandbox.__kiteguardReceipts[0].override, false);
    assert.strictEqual(receiptsPosted(sandbox).length, 1, "receipt posted to bridge");
    ok("BLOCK close: not forwarded, receipt recorded");
  }

  // 2. Two-step override forwards the exact original request + logs receipt.
  {
    const { sandbox, body, calls } = setup();
    const args = unlimitedApprove();
    const p = sandbox.ethereum.request(args);
    await tick();
    const req = lastConfirm(sandbox);
    assert(req && req.decision.verdict === "block");
    assert.strictEqual(req.spender, undefined,
      "no page-supplied spender/text crosses; background derives it");
    assert.strictEqual(req.decision.rule, "R_UNLIMITED_APPROVAL");
    answerConfirm(sandbox, true, true);
    assert.strictEqual(await p, "forwarded");
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(JSON.stringify(calls[0]), JSON.stringify(args), "snapshotted request forwarded, deep-equal");
    assert.notStrictEqual(calls[0], args, "forwarded object is the snapshot, not the page object");
    const r = sandbox.__kiteguardReceipts[0];
    assert(r && r.verdict === "BLOCK" && r.override === true && r.rule === "R_UNLIMITED_APPROVAL");
    assert.strictEqual(r.origin, "https://pancakeswap.finance");
    assert.strictEqual(r.spender.toLowerCase(), SPENDER.toLowerCase());
    assert(r.timestamp && !isNaN(Date.parse(r.timestamp)));
    assert.strictEqual(r.action, "override");
    assert.strictEqual(receiptsPosted(sandbox).length, 1, "override receipt posted to bridge");
    assert.strictEqual(JSON.stringify(receiptsPosted(sandbox)[0].msg.receipt), JSON.stringify(r));
    ok("two-step override: exact request forwarded, receipt posted to bridge");
  }

  // 3. QUEUE unchanged: Continue forwards, Reject does not.
  {
    const { sandbox, body, calls } = setup();
    const limited = {
      method: "eth_sendTransaction",
      params: [{ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", value: "0x0",
        data: "0x095ea7b3" + "0".repeat(24) + SPENDER.slice(2) +
              (100000).toString(16).padStart(64, "0") }],
    };
    const p = sandbox.ethereum.request(limited);
    await tick();
    answerConfirm(sandbox, true, false);
    assert.strictEqual(await p, "forwarded");
    assert.strictEqual(calls.length, 1);
    const p2 = sandbox.ethereum.request(limited);
    await tick();
    answerConfirm(sandbox, false, false);
    await assert.rejects(p2, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 1, "rejected QUEUE not forwarded");
    assert.strictEqual(sandbox.__kiteguardReceipts.length, 2, "QUEUE continue+reject both recorded");
    assert.strictEqual(sandbox.__kiteguardReceipts[0].action, "continue");
    assert.strictEqual(sandbox.__kiteguardReceipts[1].action, "reject");
    assert.strictEqual(receiptsPosted(sandbox).length, 2);
    ok("QUEUE continue/reject unchanged");
  }

  // 4. ALLOW read-only passes straight through, no popup.
  {
    const { sandbox, body, calls } = setup();
    const before = body.children.length;
    assert.strictEqual(await sandbox.ethereum.request({ method: "eth_blockNumber", params: [] }), "forwarded");
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(body.children.length, before, "no popup for read-only");
    assert.strictEqual(sandbox.__kiteguardReceipts.length, 0, "no receipt for read-only ALLOW");
    ok("ALLOW read-only unchanged");
  }

  console.log(passed + "/4 extension override tests passed");
})().catch((e) => { console.error(e); process.exit(1); });
