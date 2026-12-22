/* KiteGuard Chrome extension v1.0.6 (policy v1.0.3)
 * Decisions come from policy.js (the exact same file as the public
 * try-it page, byte-identical). This file wraps every wallet-provider
 * entry point (request, legacy send, legacy sendAsync) in the page
 * MAIN world, including in iframes (manifest all_frames).
 *
 * Hostile-page hardening (external review round 3, 22 Dec 2026):
 *  - evaluate + a private copy of the read-only list are captured at
 *    load; policy.js also freezes its exports, so a page cannot add
 *    eth_sendTransaction to READ_ONLY or swap evaluate afterwards.
 *  - Every request is snapshotted exactly once (each property read a
 *    single time, deep-copied). The snapshot is what gets evaluated,
 *    shown, receipted, and forwarded — a method getter that changes
 *    its answer, or params mutated while confirmation is open,
 *    cannot change what reaches the wallet.
 *  - Confirmation happens in an extension-owned window
 *    (confirm.html, opened by the background worker), not in page
 *    DOM, so the page cannot click "I understand the risk" /
 *    "Continue anyway" itself. The result must carry a proof:
 *    sha256(secret + id + proceed + override), where the secret is
 *    generated here at document_start and handed to the isolated
 *    bridge/background before page scripts run. A forged
 *    window.postMessage result without the proof is ignored.
 *    Honest limit: if a page somehow observes the document_start
 *    handshake (it should not — content scripts run first), it
 *    could forge proofs; and a page can still forge a receipt for
 *    its own origin. Until the public hostile-page test
 *    (docs/hostile-test.html) passes in real Chrome with MetaMask,
 *    describe this as: warns on requests from cooperative sites.
 *  - Fail closed: if the extension confirmation window cannot be
 *    opened/acknowledged, the request is rejected, never forwarded
 *    on an in-page click.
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
  var READ_ONLY = {};
  Object.keys(policy.READ_ONLY || {}).forEach(function (k) { READ_ONLY[k] = 1; });
  Object.freeze(READ_ONLY);
  function evaluate(method, params, origin) {
    return evaluateFn(method, params, origin);
  }

  /* --- secret handshake with the isolated bridge (document_start) --- */
  function randomHex(bytes) {
    var buf = new Uint8Array(bytes);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(buf);
    } else {
      for (var i = 0; i < bytes; i++) buf[i] = Math.floor(Math.random() * 256);
    }
    var out = "";
    buf.forEach(function (b) { out += (b < 16 ? "0" : "") + b.toString(16); });
    return out;
  }
  var SECRET = randomHex(32);
  var handshakeDone = false;
  function sendHandshake() {
    if (handshakeDone) return;
    try {
      window.postMessage({ type: "kiteguard.handshake.v1", secret: SECRET },
        location.origin);
    } catch (e) {}
  }
  sendHandshake();
  var handshakeTimer = setInterval(function () {
    if (handshakeDone) { clearInterval(handshakeTimer); return; }
    sendHandshake();
  }, 50);
  setTimeout(function () { clearInterval(handshakeTimer); }, 10000);

  /* Compact SHA-256 (public-domain style implementation by
   * geraintluff); ASCII input only, which is all the proof uses. */
  function sha256Hex(ascii) {
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var maxWord = Math.pow(2, 32), result = "", words = [],
      asciiBitLength = ascii.length * 8,
      hash = sha256Hex.h = sha256Hex.h || [],
      k = sha256Hex.k = sha256Hex.k || [],
      primeCounter = k.length, isComposite = {};
    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (var i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (Math.pow(candidate, .5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += "\x80";
    while (ascii.length % 64 - 56) ascii += "\x00";
    for (i = 0; i < ascii.length; i++) {
      var j = ascii.charCodeAt(i);
      if (j >> 8) return null;
      words[i >> 2] |= j << ((3 - i) % 4) * 8;
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16), oldHash = hash;
      hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2], a = hash[0], e = hash[4],
          temp1 = hash[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) +
            ((e & hash[5]) ^ ((~e) & hash[6])) + k[i] +
            (w[i] = (i < 16) ? w[i] : (w[i - 16] +
              (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] +
              (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0),
          temp2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) +
            ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16) ? 0 : "") + b.toString(16);
      }
    }
    return result;
  }
  function proofFor(id, proceed, override) {
    return sha256Hex(SECRET + "\n" + id + "\n" +
      (proceed ? "1" : "0") + "\n" + (override ? "1" : "0"));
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
    var out = {};
    seen.set(value, out);
    Object.keys(value).forEach(function (key) {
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
      window.postMessage({ type: "kiteguard.receipt.v1", receipt: r },
        location.origin);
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

  /* --- confirmation in the extension-owned window --- */
  var pending = {}; /* id -> {resolve, acked, timer} */
  window.addEventListener("message", function (ev) {
    if (ev.source !== window || ev.origin !== location.origin) return;
    var d = ev.data;
    if (!d || typeof d.type !== "string") return;
    if (d.type === "kiteguard.handshake.ack.v1") {
      handshakeDone = true;
      clearInterval(handshakeTimer);
      return;
    }
    if (d.type === "kiteguard.confirm.ack.v1" && pending[d.id]) {
      pending[d.id].acked = true;
      if (pending[d.id].timer) clearTimeout(pending[d.id].timer);
      return;
    }
    if (d.type === "kiteguard.confirm.result.v1" && pending[d.id]) {
      var entry = pending[d.id];
      var proceed = d.proceed === true, override = d.override === true;
      /* The page can postMessage anything; only a result carrying
       * the proof computed from our document_start secret counts. */
      if (d.proof !== proofFor(d.id, proceed, override)) return;
      delete pending[d.id];
      if (entry.timer) clearTimeout(entry.timer);
      entry.resolve({ proceed: proceed, override: override });
    }
  });

  function askUser(decision, spender) {
    return new Promise(function (resolve) {
      var id = randomHex(16);
      var entry = { resolve: resolve, acked: false, timer: null };
      pending[id] = entry;
      /* Fail closed: no acknowledgement from the extension within
       * 4s (bridge/background/window unavailable) means reject. */
      entry.timer = setTimeout(function () {
        if (pending[id] && !pending[id].acked) {
          delete pending[id];
          resolve({ proceed: false, override: false, unavailable: true });
        }
      }, 4000);
      try {
        window.postMessage({
          type: "kiteguard.confirm.request.v1",
          id: id,
          origin: location.origin,
          spender: spender,
          decision: {
            verdict: decision.verdict, title: decision.title,
            reason: decision.reason, lines: decision.lines,
            rule: decision.rule, policyVersion: decision.policyVersion
          }
        }, location.origin);
      } catch (e) {
        delete pending[id];
        clearTimeout(entry.timer);
        resolve({ proceed: false, override: false, unavailable: true });
      }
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
    if (READ_ONLY[method]) return Promise.resolve();
    var decision = evaluate(method, req.params, location.origin);
    if (decision.verdict === "allow") return Promise.resolve();
    var spender = extractSpender(method, req.params);
    return askUser(decision, spender).then(function (answer) {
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
    requests.forEach(function (r) {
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
          if (READ_ONLY[method]) return originalSend(method, paramsSnap);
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
        if (requests.every(function (r) { return r && READ_ONLY[r.method]; })) {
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
        if (requests.every(function (r) { return r && READ_ONLY[r.method]; })) {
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
        window.ethereum.providers.forEach(wrapProvider);
      }
    }
    if (window.bitkeep && window.bitkeep.ethereum) wrapProvider(window.bitkeep.ethereum);
    if (window.bitget && window.bitget.ethereum) wrapProvider(window.bitget.ethereum);
  }
  window.addEventListener("eip6963:announceProvider", function (ev) {
    if (ev.detail && ev.detail.provider) wrapProvider(ev.detail.provider);
  });
  scan();
  var tries = 0;
  var timer = setInterval(function () {
    scan();
    if (++tries > 100) clearInterval(timer);
  }, 100);
})();
