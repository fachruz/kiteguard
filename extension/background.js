/* KiteGuard background service worker v1.0.7.
 * Jobs: (1) validate receipt messages from our content-script bridge
 * and append them to chrome.storage.local; (2) recompute the policy
 * verdict ITSELF from the request snapshot (policy.js, loaded below)
 * and open the extension-owned confirmation window (confirm.html)
 * with text built here — page-supplied popup text, verdicts, and
 * confirmation ids are never accepted (external review round 4:
 * a page reused a request id to show benign "Connect site" text
 * over an unlimited approval, and read the old MAIN-world proof
 * secret by hooking String.prototype.charCodeAt). Confirmation
 * ids are generated here; duplicate ids/nonces are rejected. The
 * owner's answer returns via chrome.runtime to the isolated bridge
 * and over the private document_start MessageChannel to the page
 * wrapper. No secret lives in the page world. It moves no funds,
 * holds no keys, sends nothing to any server. Honest limit:
 * MAIN-world wrapping shares a realm with the page; KiteGuard
 * warns on requests from cooperative sites until the hostile-page
 * test passes in real Chrome with MetaMask. */
"use strict";
try {
  if (typeof importScripts === "function" &&
      !(typeof KiteGuardPolicy !== "undefined" && KiteGuardPolicy)) {
    importScripts("policy.js");
  }
} catch (e) { /* policy unavailable: confirmations fail closed */ }
var KEY = "kiteguard.receipts.v1";
var MAX = 500;
var hasOwn = Object.prototype.hasOwnProperty;
function nullMap(obj) { var m = Object.create(null); Object.keys(obj).forEach(function (k) { m[k] = obj[k]; }); return m; }
var VERDICTS = nullMap({ BLOCK: 1, QUEUE: 1 });
var ACTIONS = nullMap({ blocked: 1, override: 1, continue: 1, reject: 1 });
function str(v, max) { return typeof v === "string" && v.length <= max ? v : null; }
function validateReceipt(r) {
  if (!r || typeof r !== "object" || Array.isArray(r)) return null;
  if (!hasOwn.call(VERDICTS, r.verdict) || !hasOwn.call(ACTIONS, r.action)) return null;
  if (typeof r.override !== "boolean") return null;
  if (r.action === "override" && r.override !== true) return null;
  var out = {
    verdict: r.verdict,
    action: r.action,
    override: r.override,
    rule: str(r.rule, 64),
    policyVersion: str(r.policyVersion, 16),
    timestamp: str(r.timestamp, 40),
    origin: str(r.origin, 300),
    spender: r.spender == null ? null : str(r.spender, 64),
    method: str(r.method, 64)
  };
  if (!out.rule || !out.policyVersion || !out.timestamp || !out.origin || !out.method) return null;
  if (isNaN(Date.parse(out.timestamp))) return null;
  if (!/^https?:\/\/[^\s]+$/.test(out.origin)) return null;
  if (out.spender !== null && !/^0x[0-9a-fA-F]{40}$/.test(out.spender)) return null;
  if (!/^[A-Za-z0-9_]+$/.test(out.rule) || !/^[A-Za-z0-9_.]+$/.test(out.method)) return null;
  return out;
}
function handleReceipt(msg, sender, storage, done) {
  var receipt = validateReceipt(msg.receipt);
  if (!receipt) { done({ ok: false, error: "bad-receipt" }); return false; }
  var senderOrigin = null;
  try { senderOrigin = new URL(sender.url).origin; } catch (e) {}
  if (!senderOrigin || senderOrigin !== receipt.origin) {
    done({ ok: false, error: "origin-mismatch" }); return false;
  }
  var ageMs = Date.now() - Date.parse(receipt.timestamp);
  if (!(ageMs >= -60000 && ageMs <= 10 * 60 * 1000)) {
    done({ ok: false, error: "stale-receipt" }); return false;
  }
  if (!/^1\.0\.[0-9]+$/.test(receipt.policyVersion)) {
    done({ ok: false, error: "bad-policy-version" }); return false;
  }
  storage.get(KEY, function (data) {
    var list = data && Array.isArray(data[KEY]) ? data[KEY] : [];
    list.push(receipt);
    if (list.length > MAX) list = list.slice(list.length - MAX);
    var obj = {}; obj[KEY] = list;
    storage.set(obj, function () { done({ ok: true, count: list.length }); });
  });
  return true;
}


/* --- confirmation window state --- */
var pending = Object.create(null); /* id -> entry */
var pendingNonces = Object.create(null); /* tab:frame:nonce -> id */
function frameKey(sender) {
  return (sender && sender.tab ? sender.tab.id : "?") + ":" +
    (sender && typeof sender.frameId === "number" ? sender.frameId : 0);
}
function randomHex(bytes) {
  var buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.prototype.map.call(buf, function (b) {
    return (b < 16 ? "0" : "") + b.toString(16);
  }).join("");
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
    return typeof tx.to === "string" ? tx.to : null;
  } catch (e) { return null; }
}
function isExtensionPage(sender) {
  return !!(sender && sender.id === chrome.runtime.id &&
    typeof sender.url === "string" &&
    sender.url.indexOf("chrome-extension://" + chrome.runtime.id + "/") === 0);
}
function sendResult(entry, proceed, override) {
  return new Promise(function (resolve) {
    try {
      chrome.tabs.sendMessage(entry.tabId, {
        type: "kiteguard.confirm.result.v2", nonce: entry.nonce,
        proceed: proceed, override: override,
        decision: entry.decision, spender: entry.spender
      }, { frameId: entry.frameId }, function () {
        void chrome.runtime.lastError;
        resolve(true);
      });
    } catch (e) { resolve(false); }
  });
}
function forget(entry, id) {
  delete pending[id];
  delete pendingNonces[entry.nonceKey];
}
function handleMessage(msg, sender, storage, done) {
  done = done || function () {};
  if (!msg || typeof msg.type !== "string") {
    done({ ok: false, error: "unknown-type" }); return false;
  }
  /* Extension-page messages (confirm.html). */
  if (msg.type === "kiteguard.confirm.get" ||
      msg.type === "kiteguard.confirm.decide") {
    if (!isExtensionPage(sender)) {
      done({ ok: false, error: "bad-sender" }); return false;
    }
    var entry = hasOwn.call(pending, msg.id) ? pending[msg.id] : null;
    if (!entry) { done({ ok: false, error: "unknown-confirm" }); return false; }
    if (msg.type === "kiteguard.confirm.get") {
      done({ ok: true, origin: entry.origin, spender: entry.spender,
             decision: entry.decision });
      return false;
    }
    var proceed = msg.proceed === true, override = msg.override === true;
    forget(entry, msg.id);
    sendResult(entry, proceed, override).then(function () {
      done({ ok: true });
    });
    return true; /* async response */
  }
  /* Content-script bridge messages: must come from a tab. */
  if (!sender || sender.id !== chrome.runtime.id || !sender.tab) {
    done({ ok: false, error: "bad-sender" }); return false;
  }
  if (msg.type === "kiteguard.receipt.v1") {
    return handleReceipt(msg, sender, storage, done);
  }
  if (msg.type === "kiteguard.confirm.request.v2") {
    /* Only the snapshot crosses. Any page-supplied decision/title/
     * reason/id in the message is ignored or rejected outright. */
    if (typeof msg.nonce !== "string" || !/^[0-9a-f]{32}$/.test(msg.nonce) ||
        typeof msg.method !== "string" ||
        !/^[A-Za-z0-9_.]{1,64}$/.test(msg.method) ||
        (msg.params !== undefined && !Array.isArray(msg.params))) {
      done({ ok: false, error: "bad-confirm" }); return false;
    }
    var paramsJson;
    try { paramsJson = JSON.stringify(msg.params || []); }
    catch (e) { done({ ok: false, error: "bad-confirm" }); return false; }
    if (!paramsJson || paramsJson.length > 200000) {
      done({ ok: false, error: "bad-confirm" }); return false;
    }
    var senderOrigin = null;
    try { senderOrigin = new URL(sender.url).origin; } catch (e) {}
    if (!senderOrigin || senderOrigin !== msg.origin) {
      done({ ok: false, error: "origin-mismatch" }); return false;
    }
    var nonceKey = frameKey(sender) + ":" + msg.nonce;
    if (hasOwn.call(pendingNonces, nonceKey)) {
      done({ ok: false, error: "duplicate-nonce" }); return false;
    }
    if (msg.id !== undefined && hasOwn.call(pending, msg.id)) {
      done({ ok: false, error: "duplicate-id" }); return false;
    }
    var policy = (typeof KiteGuardPolicy !== "undefined") ? KiteGuardPolicy : null;
    if (!policy || typeof policy.evaluate !== "function") {
      done({ ok: false, error: "no-policy" }); return false;
    }
    /* The verdict and every word in the window are computed here,
     * from the snapshot, with the same policy.js the page checker
     * uses. Benign text supplied by a page cannot ride along. */
    var decision = policy.evaluate(msg.method, msg.params || [], senderOrigin);
    var entry2 = {
      tabId: sender.tab.id,
      frameId: typeof sender.frameId === "number" ? sender.frameId : 0,
      nonce: msg.nonce, nonceKey: nonceKey,
      origin: senderOrigin,
      spender: extractSpender(msg.method, msg.params || []),
      decision: {
        verdict: decision.verdict === "block" ? "block" : "queue",
        title: decision.title, reason: decision.reason,
        lines: decision.lines, rule: decision.rule,
        policyVersion: decision.policyVersion
      },
      windowId: null
    };
    if (decision.verdict === "allow") {
      sendResult(entry2, true, false).then(function () {
        done({ ok: true, verdict: "allow" });
      });
      return true;
    }
    var id = randomHex(16);
    while (hasOwn.call(pending, id)) id = randomHex(16);
    entry2.id = id;
    pending[id] = entry2;
    pendingNonces[nonceKey] = id;
    try {
      chrome.windows.create({
        url: chrome.runtime.getURL("confirm.html") + "?id=" + id,
        type: "popup", width: 460, height: 640, focused: true
      }, function (win) {
        if (chrome.runtime.lastError || !win) {
          forget(entry2, id);
          done({ ok: false, error: "window-failed" });
          return;
        }
        entry2.windowId = win.id;
        done({ ok: true, verdict: entry2.decision.verdict });
      });
    } catch (e) {
      forget(entry2, id);
      done({ ok: false, error: "window-failed" });
      return false;
    }
    return true; /* async response */
  }
  done({ ok: false, error: "unknown-type" });
  return false;
}
if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
    return handleMessage(msg, sender, chrome.storage.local, sendResponse);
  });
  if (chrome.windows && chrome.windows.onRemoved) {
    chrome.windows.onRemoved.addListener(function (windowId) {
      Object.keys(pending).forEach(function (id) {
        if (pending[id].windowId === windowId) {
          var entry = pending[id];
          forget(entry, id);
          /* Owner closed the window without answering: reject. */
          sendResult(entry, false, false);
        }
      });
    });
  }
}
if (typeof globalThis !== "undefined") {
  globalThis.__kiteguardBackground = {
    validateReceipt: validateReceipt, handleMessage: handleMessage,
    KEY: KEY, MAX: MAX, _pending: pending, _pendingNonces: pendingNonces,
    extractSpender: extractSpender
  };
}
