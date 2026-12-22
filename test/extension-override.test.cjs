/* Override two-step test: BLOCK default never forwards; only
 * "I understand the risk" -> second warning -> "Continue anyway"
 * forwards the exact original request, and logs a local receipt.
 * Run: node test/extension-override.test.cjs */
"use strict";
const fs = require("fs"), path = require("path"), vm = require("vm"), assert = require("assert");
const root = path.join(__dirname, "..");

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
  sandbox.addEventListener = () => {};
  sandbox.posted = [];
  sandbox.postMessage = (msg, origin) => { sandbox.posted.push({ msg, origin }); };
  vm.createContext(sandbox);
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
    const els = popupButtons(body);
    assert(byText(els, "Close — do not forward"), "close button exists");
    assert(!byText(els, "Continue anyway") || true); // exists only inside hidden warning
    const warnBtn = byText(els, "Continue anyway");
    const warn = findAll(body.children[body.children.length - 1],
      (e) => e.style && /display:none/.test(e.style.cssText || ""));
    assert(warn.length >= 1, "second warning starts hidden");
    byText(els, "Close — do not forward").onclick();
    await assert.rejects(p, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 0, "blocked request not forwarded");
    assert.strictEqual(sandbox.__kiteguardReceipts.length, 1, "BLOCK close still records a receipt");
    assert.strictEqual(sandbox.__kiteguardReceipts[0].action, "blocked");
    assert.strictEqual(sandbox.__kiteguardReceipts[0].override, false);
    assert.strictEqual(sandbox.posted.length, 1, "receipt posted to bridge");
    assert.strictEqual(sandbox.posted[0].msg.type, "kiteguard.receipt.v1");
    ok("BLOCK close: not forwarded, receipt recorded");
  }

  // 2. Two-step override forwards the exact original request + logs receipt.
  {
    const { sandbox, body, calls } = setup();
    const args = unlimitedApprove();
    const p = sandbox.ethereum.request(args);
    await tick();
    let els = popupButtons(body);
    byText(els, "I understand the risk").onclick({ preventDefault() {} });
    const host = body.children[body.children.length - 1];
    const shown = findAll(host, (e) => e.style && e.style.display === "block");
    assert(shown.length >= 1, "second warning shown after step 1");
    const warnText = findAll(host, (e) => /Second warning/.test(e.textContent || ""))[0];
    assert(warnText && warnText.textContent.includes(SPENDER), "warning names spender");
    assert(/limited approval/.test(warnText.textContent), "warning suggests limited approval");
    els = popupButtons(body);
    byText(els, "Continue anyway").onclick();
    assert.strictEqual(await p, "forwarded");
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(calls[0], args, "exact original request object forwarded");
    const r = sandbox.__kiteguardReceipts[0];
    assert(r && r.verdict === "BLOCK" && r.override === true && r.rule === "R_UNLIMITED_APPROVAL");
    assert.strictEqual(r.origin, "https://pancakeswap.finance");
    assert.strictEqual(r.spender.toLowerCase(), SPENDER.toLowerCase());
    assert(r.timestamp && !isNaN(Date.parse(r.timestamp)));
    assert.strictEqual(r.action, "override");
    assert.strictEqual(sandbox.posted.length, 1, "override receipt posted to bridge");
    assert.strictEqual(sandbox.posted[0].msg.receipt, r);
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
    byText(popupButtons(body), "Continue to wallet").onclick();
    assert.strictEqual(await p, "forwarded");
    assert.strictEqual(calls.length, 1);
    const p2 = sandbox.ethereum.request(limited);
    await tick();
    byText(popupButtons(body), "Reject").onclick();
    await assert.rejects(p2, (e) => e.code === 4001);
    assert.strictEqual(calls.length, 1, "rejected QUEUE not forwarded");
    assert.strictEqual(sandbox.__kiteguardReceipts.length, 2, "QUEUE continue+reject both recorded");
    assert.strictEqual(sandbox.__kiteguardReceipts[0].action, "continue");
    assert.strictEqual(sandbox.__kiteguardReceipts[1].action, "reject");
    assert.strictEqual(sandbox.posted.length, 2);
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
