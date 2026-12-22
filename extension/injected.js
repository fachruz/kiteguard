/* KiteGuard Chrome extension v1.0.8 (policy v1.0.5)
 * Decisions come from policy.js (the exact same file as the public
 * try-it page, byte-identical). This file wraps every wallet-provider
 * entry point (request, legacy send, legacy sendAsync) in the page
 * MAIN world, including in iframes (manifest all_frames), and keeps
 * scanning for providers that appear late.
 *
 * Hostile-page hardening (external review rounds 3-5, 22 Dec 2026):
 *  - evaluate + a private null-prototype read-only copy are captured
 *    at load; policy.js freezes its exports and its lookups ignore
 *    Object.prototype pollution.
 *  - Every request is snapshotted exactly once (each property read a
 *    single time, deep-copied into null-prototype objects). The
 *    snapshot is evaluated, shown, receipted, and forwarded.
 *  - No secret lives in the page MAIN world (round 4: a page hooking
 *    String.prototype.charCodeAt read the old proof secret while it
 *    was hashed). Instead, at document_start — before page scripts
 *    run — this script opens a private MessageChannel to the
 *    isolated-world bridge and hands over the other port exactly
 *    once. Confirmation requests, results, and receipts travel only
 *    over that port; window.postMessage results are ignored, so a
 *    page cannot forge an answer it cannot address. The background
 *    worker recomputes the verdict itself from the request snapshot
 *    and builds the confirmation text; page-supplied popup text is
 *    never accepted, and duplicate confirmation ids are rejected.
 *  - Cheap built-in capture (round 5): Function.prototype.call,
 *    Array.prototype.every/forEach and MessagePort postMessage are
 *    captured bound at load, so replacing them afterwards does not
 *    flip the read-only check, the batch check, or the channel.
 *  - Honest MAIN-world limit, stated plainly: a malicious page
 *    CAN bypass this wrapper. It shares the page's JavaScript
 *    realm; round 5 showed hooks installed AFTER load (replaced
 *    Function.prototype.call / Array.prototype.every /
 *    MessagePort.prototype.postMessage) reaching the wallet with
 *    no real approval, and no document_start timing is required.
 *    The captures above close those specific hooks, not the class.
 *    Real protection against a malicious page needs enforcement
 *    at the wallet/account level, outside the page. Describe this
 *    as: warns on requests from cooperative sites. Hostile-page
 *    hardening stops here by decision (22 Dec 2026); the next
 *    proof is a second person, own wallet, landed tx hash.
 *  - Fail closed: if the private channel / confirmation window is
 *    unavailable, guarded requests are rejected, never forwarded.
 * BLOCK is the default: forwarding a blocked request needs the
 * deliberate two-step override in the extension window. Every
 * BLOCK, override, and QUEUE decision is recorded as a receipt in
 * chrome.storage.local via the bridge + background worker.
 * Nothing is sent to any server. No keys, never sends funds.
 */
(function () {
  "use strict";
  if (window.__kiteguardInstalled) return;
  try {
    Object.defineProperty(window, "__kiteguardInstalled",
      { value: true, writable: false, configurable: false });
  } catch (e) { window.__kiteguardInstalled = true; }
  var policy = window.KiteGuardPolicy;
  if (!policy || typeof policy.evaluate !== "function") return;
  /* Capture at load: later page mutation of KiteGuardPolicy (even if
   * the freeze were bypassed) cannot reach these private copies. */
  var evaluateFn = policy.evaluate;
  /* Captured bound at load (round 5). */
  var fnCall = Function.prototype.call;
  var hasOwnBound = fnCall.bind(Object.prototype.hasOwnProperty);
  var arrayEvery = fnCall.bind(Array.prototype.every);
  var arrayForEach = fnCall.bind(Array.prototype.forEach);
  var objectKeys = Object.keys;
  function hasOwn(obj, key) { return hasOwnBound(obj, key); }
  var READ_ONLY = Object.create(null);
  arrayForEach(objectKeys(policy.READ_ONLY || {}), function (k) { READ_ONLY[k] = 1; });
  Object.freeze(READ_ONLY);
  function isReadOnly(method) { return hasOwn(READ_ONLY, method); }
  function evaluate(method, params, origin) {
    return evaluateFn(method, params, origin);
  }

  /* --- private channel to the isolated bridge (document_start) ---
   * Established before page scripts run; the port is handed over
   * exactly once and never re-sent, so a page that loads later has
   * no address to forge confirmation answers to. No secret is kept
   * or hashed in this world. */
  var port = null;
  var portPostMessage = null; /* captured bound at channel setup */
  var channelReady = false;
  var readyWaiters = [];
  var pending = Object.create(null); /* nonce -> {resolve, acked, timer} */
  function onChannelMessage(ev) {
    var d = ev && ev.data;
    if (!d || typeof d.type !== "string") return;
    if (d.type === "kiteguard.channel.ack.v2") {
      channelReady = true;
      arrayForEach(readyWaiters.splice(0), function (fn) { fn(true); });
      return;
    }
    if (d.type === "kiteguard.confirm.ack.v2" && pending[d.nonce]) {
      pending[d.nonce].acked = true;
      if (pending[d.nonce].timer) clearTimeout(pending[d.nonce].timer);
      return;
    }
    if (d.type === "kiteguard.confirm.result.v2" && pending[d.nonce]) {
      var entry = pending[d.nonce];
      delete pending[d.nonce];
      if (entry.timer) clearTimeout(entry.timer);
      entry.resolve({
        proceed: d.proceed === true, override: d.override === true,
        decision: d.decision || null, spender: d.spender || null
      });
    }
  }
  try {
    var MessageChannelCtor = window.MessageChannel;
    var channel = new MessageChannelCtor();
    port = channel.port1;
    try {
      /* Capture the function object itself: hooking
       * MessagePort.prototype.postMessage afterwards (round 5)
       * cannot reach this bound copy. */
      portPostMessage = fnCall.bind(port.postMessage, port);
    } catch (e) { portPostMessage = null; }
    port.onmessage = onChannelMessage;
    if (port.start) port.start();
    window.postMessage({ type: "kiteguard.channel.v2" },
      location.origin, [channel.port2]);
  } catch (e) { port = null; }
  function whenChannelReady(timeoutMs) {
    if (channelReady) return Promise.resolve(true);
    if (!port) return Promise.resolve(false);
    return new Promise(function (resolve) {
      var done = false;
      readyWaiters.push(function (ok) { if (!done) { done = true; resolve(ok); } });
      setTimeout(function () { if (!done) { done = true; resolve(channelReady); } },
        timeoutMs);
    });
  }
  function randomHex(bytes) {
    var buf = new Uint8Array(bytes);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(buf);
    } else {
      for (var i = 0; i < bytes; i++) buf[i] = Math.floor(Math.random() * 256);
    }
    var out = "";
    arrayForEach(buf, function (b) { out += (b < 16 ? "0" : "") + b.toString(16); });
    return out;
  }

  /* --- snapshot: read every property exactly once, deep copy --- */
  function snapshot(value, seen) {
    if (value === null || value === undefined) return value;
    var t = typeof value;
    if (t === "string" || t === "number" || t === "boolean" || t === "bigint") {
      return value;
    }
    if (t !== "object") return undefined; /* functions/symbols dropped */
    seen = seen || new WeakMap();
    if (seen.has(value)) return seen.get(value);
    if (Array.isArray(value)) {
      var arr = [];
      seen.set(value, arr);
      var len = value.length; /* read once */
      for (var i = 0; i < len; i++) arr.push(snapshot(value[i], seen));
      return arr;
    }
    var out = Object.create(null);
    seen.set(value, out);
    arrayForEach(objectKeys(value), function (key) {
      var v = value[key]; /* the single read: getters fire once */
      var copied = snapshot(v, seen);
      if (copied !== undefined) out[key] = copied;
    });
    return out;
  }

  /* Receipts: posted to the ISOLATED-world bridge for central
   * storage. Never sent to any server. */
  var receipts = [];
  try {
    Object.defineProperty(window, "__kiteguardReceipts", {
      get: function () { return receipts.slice(); }, configurable: false
    });
  } catch (e) { window.__kiteguardReceipts = receipts; }
  function logReceipt(r) {
    receipts.push(r);
    try {
      if (portPostMessage) portPostMessage({ type: "kiteguard.receipt.v2", receipt: r });
    } catch (e) {}
  }
  function extractSpender(method, params) {
    try {
      var tx = (params && params[0]) || {};
      if (method === "wallet_sendCalls") {
        var calls = Array.isArray(tx.calls) ? tx.calls : [];
        for (var i = 0; i < calls.length; i++) {
          var sp = extractSpender("eth_sendTransaction", [calls[i]]);
          if (sp) return sp;
        }
        return null;
      }
      var data = String(tx.data || tx.input || "");
      var sel = data.slice(0, 10).toLowerCase();
      var wordAddr = function (idx) {
        var w = data.slice(10 + idx * 64, 10 + (idx + 1) * 64);
        return w.length === 64 ? "0x" + w.slice(24) : null;
      };
      if (sel === "0x095ea7b3" || sel === "0x39509351" || sel === "0xa22cb465") return wordAddr(0);
      if (sel === "0x87517c45" || sel === "0xd505accf") return wordAddr(1);
      if (method === "eth_signTypedData_v4" || method === "eth_signTypedData") {
        var td = typeof params[1] === "string" ? JSON.parse(params[1]) : params[1];
        var m = td && td.message;
        if (m) return m.spender || (m.details && m.details.spender) || null;
      }
      return tx.to || null;
    } catch (e) { return null; }
  }

  /* --- confirmation via private channel -> bridge -> background ---
   * Only the request snapshot crosses; the background recomputes
   * the verdict and builds the window text itself. */
  function askUser(req) {
    return whenChannelReady(4000).then(function (ready) {
      if (!ready || !port) {
        return { proceed: false, override: false, unavailable: true };
      }
      return new Promise(function (resolve) {
        var nonce = randomHex(16);
        var entry = { resolve: resolve, acked: false, timer: null };
        pending[nonce] = entry;
        entry.timer = setTimeout(function () {
          if (pending[nonce] && !pending[nonce].acked) {
            delete pending[nonce];
            resolve({ proceed: false, override: false, unavailable: true });
          }
        }, 4000);
        try {
          if (!portPostMessage) throw new Error("no channel");
          portPostMessage({
            type: "kiteguard.confirm.request.v2",
            nonce: nonce,
            origin: location.origin,
            method: req.method,
            params: req.params
          });
        } catch (e) {
          delete pending[nonce];
          clearTimeout(entry.timer);
          resolve({ proceed: false, override: false, unavailable: true });
        }
      });
    });
  }

  var wrapped = new WeakSet();
  /* Core guard over an already-snapshotted request. Resolves when
   * the snapshot may proceed to the wallet, throws 4001 when
   * KiteGuard/owner stops it. */
  function guard(req) {
    var method = req && req.method;
    if (typeof method !== "string" || !method) {
      var bad = new Error("KiteGuard BLOCK: malformed wallet request (no method).");
      bad.code = 4001;
      return Promise.reject(bad);
    }
    if (isReadOnly(method)) return Promise.resolve();
    var decision = evaluate(method, req.params, location.origin);
    if (decision.verdict === "allow") return Promise.resolve();
    var spender = extractSpender(method, req.params);
    return askUser(req).then(function (answer) {
      /* Background verdict is authoritative when present. */
      if (answer && answer.decision && answer.decision.rule) {
        decision = {
          verdict: answer.decision.verdict === "block" ? "block" : "queue",
          rule: answer.decision.rule,
          reason: answer.decision.reason || decision.reason,
          policyVersion: answer.decision.policyVersion || decision.policyVersion
        };
        if (answer.spender) spender = answer.spender;
      }
      var isBlock = decision.verdict === "block";
      logReceipt({
        verdict: isBlock ? "BLOCK" : "QUEUE",
        action: answer && answer.override ? "override"
          : answer && answer.proceed ? "continue"
          : isBlock ? "blocked" : "reject",
        rule: decision.rule, override: !!(answer && answer.override),
        timestamp: new Date().toISOString(), origin: location.origin,
        spender: spender, method: method, policyVersion: decision.policyVersion
      });
      if (!answer || !answer.proceed) {
        var err = new Error("KiteGuard " + decision.verdict.toUpperCase() +
          ": " + decision.reason +
          (answer && answer.unavailable
            ? " (confirmation window unavailable; rejected fail-closed)" : ""));
        err.code = 4001;
        throw err;
      }
    });
  }
  function guardAll(requests) {
    var chain = Promise.resolve();
    arrayForEach(requests, function (r) {
      chain = chain.then(function () { return guard(r); });
    });
    return chain;
  }
  function define(provider, name, value) {
    try { provider[name] = value; }
    catch (e) {
      try {
        Object.defineProperty(provider, name,
          { value: value, writable: true, configurable: true });
      } catch (e2) { /* locked provider: cannot guard from here */ }
    }
  }
  function wrapProvider(provider) {
    if (!provider || wrapped.has(provider)) return;
    if (typeof provider.request !== "function" &&
        typeof provider.send !== "function" &&
        typeof provider.sendAsync !== "function") return;
    wrapped.add(provider);
    try {
      Object.defineProperty(provider, "__kiteguardWrapped",
        { value: true, writable: false, configurable: false, enumerable: false });
    } catch (e) {}
    if (typeof provider.request === "function") {
      var original = provider.request.bind(provider);
      define(provider, "request", function (args) {
        var snap;
        try { snap = snapshot(args); }
        catch (e) {
          var err = new Error("KiteGuard BLOCK: request could not be snapshotted safely.");
          err.code = 4001;
          return Promise.reject(err);
        }
        return guard(snap).then(function () { return original(snap); });
      });
    }
    /* Legacy MetaMask entry points, same snapshot + guard. */
    if (typeof provider.send === "function") {
      var originalSend = provider.send.bind(provider);
      define(provider, "send", function (payload, callback) {
        if (typeof payload === "string") {
          var method = payload;
          var paramsSnap;
          try { paramsSnap = snapshot(callback); }
          catch (e) {
            var err0 = new Error("KiteGuard BLOCK: request could not be snapshotted safely.");
            err0.code = 4001;
            return Promise.reject(err0);
          }
          if (isReadOnly(method)) return originalSend(method, paramsSnap);
          return guard({ method: method, params: paramsSnap })
            .then(function () { return originalSend(method, paramsSnap); });
        }
        var snap;
        try { snap = snapshot(payload); }
        catch (e) {
          var err = new Error("KiteGuard BLOCK: request could not be snapshotted safely.");
          err.code = 4001;
          if (typeof callback === "function") { callback(err, null); return undefined; }
          return Promise.reject(err);
        }
        var requests = Array.isArray(snap) ? snap : [snap];
        if (arrayEvery(requests, function (r) { return r && isReadOnly(r.method); })) {
          return originalSend(snap, callback);
        }
        var guarded = guardAll(requests).then(function () {
          return originalSend(snap, callback);
        });
        if (typeof callback === "function") {
          guarded.catch(function (err2) { callback(err2, null); });
          return undefined;
        }
        return guarded;
      });
    }
    if (typeof provider.sendAsync === "function") {
      var originalSendAsync = provider.sendAsync.bind(provider);
      define(provider, "sendAsync", function (payload, callback) {
        var snap;
        try { snap = snapshot(payload); }
        catch (e) {
          var err = new Error("KiteGuard BLOCK: request could not be snapshotted safely.");
          err.code = 4001;
          if (typeof callback === "function") callback(err, null);
          return undefined;
        }
        var requests = Array.isArray(snap) ? snap : [snap];
        if (arrayEvery(requests, function (r) { return r && isReadOnly(r.method); })) {
          return originalSendAsync(snap, callback);
        }
        guardAll(requests).then(function () {
          originalSendAsync(snap, callback);
        }).catch(function (err2) {
          if (typeof callback === "function") callback(err2, null);
        });
        return undefined;
      });
    }
  }

  function scan() {
    if (window.ethereum) {
      wrapProvider(window.ethereum);
      if (Array.isArray(window.ethereum.providers)) {
        arrayForEach(window.ethereum.providers, wrapProvider);
      }
    }
    if (window.bitkeep && window.bitkeep.ethereum) wrapProvider(window.bitkeep.ethereum);
    if (window.bitget && window.bitget.ethereum) wrapProvider(window.bitget.ethereum);
  }
  window.addEventListener("eip6963:announceProvider", function (ev) {
    if (ev.detail && ev.detail.provider) wrapProvider(ev.detail.provider);
  });
  scan();
  /* Providers can appear or be replaced at any time (round 4: a
   * provider swapped in after a 10s scan was unguarded), so keep
   * scanning for the life of the page. WeakSet makes rescans cheap
   * and already-wrapped providers are skipped. */
  setInterval(scan, 500);
  if (document.addEventListener) {
    document.addEventListener("DOMContentLoaded", scan);
  }
})();
