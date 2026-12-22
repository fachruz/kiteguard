/* Receipt history v1.0.3: background validation + central storage,
 * bridge forwarding, history export/clear logic, forged messages rejected.
 * Run: node test/receipt-history.test.cjs */
"use strict";
const fs = require("fs"), path = require("path"), vm = require("vm"), assert = require("assert");
const root = path.join(__dirname, "..");
const load = (file, sandbox) => { vm.createContext(sandbox); vm.runInContext(fs.readFileSync(path.join(root, file), "utf8"), sandbox); return sandbox; };

const good = (over) => Object.assign({
  verdict: "BLOCK", action: "blocked", override: false, rule: "R_UNLIMITED_APPROVAL",
  policyVersion: "1.0.1", timestamp: new Date().toISOString(),
  origin: "https://pancakeswap.finance", spender: "0x" + "a".repeat(40),
  method: "eth_sendTransaction",
}, over || {});

function bgSetup() {
  const data = {};
  const sandbox = { console, Date, JSON, Math, isNaN, parseInt, URL,
    chrome: { runtime: { id: "ext-id" } } };
  load("extension/background.js", sandbox);
  const storage = {
    get: (k, cb) => cb({ [k]: data[k] }),
    set: (obj, cb) => { Object.assign(data, obj); cb && cb(); },
    remove: (k, cb) => { delete data[k]; cb && cb(); },
  };
  return { bg: sandbox.__kiteguardBackground, data, storage,
           sender: { id: "ext-id", tab: { id: 1 }, url: "https://pancakeswap.finance/swap" } };
}

let passed = 0; const ok = (n) => { passed++; console.log("ok - " + n); };

// 1. Valid BLOCK / override / QUEUE receipts stored centrally, in order.
{
  const { bg, data, storage, sender } = bgSetup();
  const send = (r) => { let res; bg.handleMessage({ type: "kiteguard.receipt.v1", receipt: r }, sender, storage, (x) => { res = x; }); return res; };
  assert.strictEqual(send(good()).ok, true);
  assert.strictEqual(send(good({ action: "override", override: true })).ok, true);
  assert.strictEqual(send(good({ verdict: "QUEUE", action: "continue", rule: "R_LIMITED_APPROVAL" })).ok, true);
  assert.strictEqual(send(good({ verdict: "QUEUE", action: "reject", rule: "R_LIMITED_APPROVAL" })).ok, true);
  const list = data[bg.KEY];
  assert.strictEqual(list.length, 4);
  assert.strictEqual(list.map((r) => r.action).join(","), "blocked,override,continue,reject");
  ok("BLOCK/override/QUEUE receipts stored centrally");
}

// 2. Forged / malformed messages rejected, nothing stored.
{
  const { bg, data, storage, sender } = bgSetup();
  const tryMsg = (msg, snd) => { let res; bg.handleMessage(msg, snd || sender, storage, (x) => { res = x; }); return res; };
  assert.strictEqual(tryMsg({ type: "kiteguard.command", receipt: good() }).ok, false, "unknown type");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good() }, { id: "evil", tab: {} }).ok, false, "bad sender id");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good() }, { id: "ext-id" }).ok, false, "no tab");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ verdict: "ALLOW" }) }).ok, false, "bad verdict");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ action: "override", override: false }) }).ok, false, "override mismatch");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ origin: "javascript:alert(1)" }) }).ok, false, "bad origin");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ spender: "not-an-address" }) }).ok, false, "bad spender");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ rule: "x".repeat(500) }) }).ok, false, "oversized field");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: "<script>" }).ok, false, "non-object");
  assert.strictEqual(tryMsg(null).ok, false, "null message");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ origin: "https://evil.example" }) }).ok, false, "receipt origin != sender tab origin");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good() }, { id: "ext-id", tab: { id: 1 } }).ok, false, "no sender url");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ timestamp: new Date(Date.now() - 3600e3).toISOString() }) }).ok, false, "backdated receipt");
  assert.strictEqual(tryMsg({ type: "kiteguard.receipt.v1", receipt: good({ policyVersion: "9.9.9" }) }).ok, false, "unknown policy version");
  assert.strictEqual((data[bg.KEY] || []).length, 0, "nothing forged was stored");
  ok("forged/malformed messages rejected");
}

// 3. Storage capped at MAX, oldest dropped.
{
  const { bg, data, storage, sender } = bgSetup();
  for (let i = 0; i < bg.MAX + 5; i++)
    bg.handleMessage({ type: "kiteguard.receipt.v1", receipt: good() }, sender, storage, () => {});
  assert.strictEqual(data[bg.KEY].length, bg.MAX);
  ok("history capped at " + bg.MAX);
}

// 4. Bridge: first private channel only; window messages ignored.
{
  const sent = []; let listener = null; let runtimeListener = null;
  const sandbox = { console, location: { origin: "https://pancakeswap.finance" },
    chrome: { runtime: { lastError: null,
      sendMessage: (m, cb) => { sent.push(m); cb && cb({ ok: true }); },
      onMessage: { addListener: (fn) => { runtimeListener = fn; } } } } };
  sandbox.window = sandbox;
  sandbox.addEventListener = (t, fn) => { if (t === "message") listener = fn; };
  load("extension/bridge.js", sandbox);
  vm.runInContext("globalThis.__win = window", sandbox);
  const win = sandbox.__win;
  /* Forged window messages (the old receipt/result paths) do nothing. */
  listener({ source: win, origin: "https://pancakeswap.finance",
             data: { type: "kiteguard.receipt.v1", receipt: good() } });
  listener({ source: win, origin: "https://pancakeswap.finance",
             data: { type: "kiteguard.confirm.result.v2", nonce: "x",
                     proceed: true, override: true } });
  assert.strictEqual(sent.length, 0, "window.postMessage forgery ignored");
  /* Document_start channel handover: first port wins. */
  const portMsgs = [];
  const fakePort = { onmessage: null, start() {},
    postMessage(m) { portMsgs.push(m); } };
  listener({ source: win, origin: "https://pancakeswap.finance",
             data: { type: "kiteguard.channel.v2" }, ports: [fakePort] });
  assert.strictEqual(portMsgs[0].type, "kiteguard.channel.ack.v2");
  const evilPort = { onmessage: null, start() {}, postMessage() {} };
  listener({ source: win, origin: "https://pancakeswap.finance",
             data: { type: "kiteguard.channel.v2" }, ports: [evilPort] });
  assert.strictEqual(evilPort.onmessage, null, "second channel rejected");
  /* Receipts and confirm snapshots travel over the port only, and
   * no page-supplied decision text is forwarded. */
  fakePort.onmessage({ data: { type: "kiteguard.receipt.v2", receipt: good() } });
  fakePort.onmessage({ data: { type: "kiteguard.confirm.request.v2",
    nonce: "b".repeat(32), method: "eth_sendTransaction", params: [{}],
    decision: { title: "Connect site" } } });
  assert.strictEqual(sent.length, 2);
  assert.strictEqual(sent[0].type, "kiteguard.receipt.v1");
  assert.strictEqual(sent[1].type, "kiteguard.confirm.request.v2");
  assert.strictEqual(sent[1].decision, undefined,
    "page-supplied popup text never forwarded");
  assert.strictEqual(sent[1].origin, "https://pancakeswap.finance");
  /* Background result relays back over the port, not the window. */
  runtimeListener({ type: "kiteguard.confirm.result.v2",
    nonce: "b".repeat(32), proceed: false, override: false,
    decision: { verdict: "block", rule: "R_UNLIMITED_APPROVAL" },
    spender: null });
  const relayed = portMsgs[portMsgs.length - 1];
  assert.strictEqual(relayed.type, "kiteguard.confirm.result.v2");
  assert.strictEqual(relayed.proceed, false);
  ok("bridge: private channel only, forged window messages ignored");
}

// 5. History page logic: newest first, export JSON, entry text.
{
  const sandbox = { console, Date, JSON };
  load("extension/history.js", sandbox);
  const h = sandbox.__kiteguardHistory;
  const list = [good({ action: "blocked" }), good({ verdict: "QUEUE", action: "continue", rule: "R_LIMITED_APPROVAL" })];
  assert.strictEqual(h.newestFirst(list)[0].action, "continue");
  assert.strictEqual(list[0].action, "blocked", "original order untouched");
  const exp = JSON.parse(h.toExport(list));
  assert.strictEqual(exp.receipts.length, 2);
  assert.strictEqual(exp.receipts[0].verdict, "QUEUE");
  assert(exp.exportedAt && !isNaN(Date.parse(exp.exportedAt)));
  assert(/BLOCK/.test(h.entryText(list[0])) && /R_UNLIMITED_APPROVAL/.test(h.entryText(list[0])));
  const html = fs.readFileSync(path.join(root, "extension/history.html"), "utf8");
  assert(/Export JSON/.test(html) && /Clear history/.test(html));
  assert(/Seal to OpenServ/.test(html) && /not connected yet/.test(html), "seal button honest about delivery");
  const pkg = JSON.parse(h.toSealPackage(list));
  assert.strictEqual(pkg.kind, "kiteguard.receipt-seal-package");
  assert.strictEqual(pkg.delivery, "not-connected");
  assert.strictEqual(pkg.receipts.length, 2);
  assert(/not been sent/.test(pkg.note));
  const js = fs.readFileSync(path.join(root, "extension/history.js"), "utf8");
  assert(/confirm\(/.test(js) && /chrome\.storage\.local\.remove/.test(js), "clear needs confirmation");
  ok("history newest-first, export, clear-with-confirmation");
}

// 6. Manifest: only storage permission, v1.0.3, history wired.
{
  const m = JSON.parse(fs.readFileSync(path.join(root, "extension/manifest.json"), "utf8"));
  assert.strictEqual(m.version, "1.0.8");
  assert.strictEqual(m.permissions.join(","), "storage");
  assert.strictEqual(m.background.service_worker, "background.js");
  assert.strictEqual(m.action.default_popup, "history.html");
  assert.strictEqual(m.options_ui.page, "history.html");
  assert(m.content_scripts.some((c) => c.world === "ISOLATED" && c.js.includes("bridge.js")));
  assert(m.content_scripts.some((c) => c.world === "MAIN" && c.js.includes("injected.js")));
  ok("manifest v1.0.8, storage-only permission");
}

console.log(passed + "/6 receipt history tests passed");
