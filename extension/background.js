/* KiteGuard background service worker v1.0.6.
 * Jobs: (1) validate receipt messages from our content-script bridge
 * and append them to chrome.storage.local; (2) hold the per-frame
 * document_start secret and open the extension-owned confirmation
 * window (confirm.html) for QUEUE/BLOCK decisions, returning the
 * owner's answer with a proof = sha256(secret, id, proceed,
 * override) that page scripts cannot forge. It moves no funds,
 * holds no keys, sends nothing to any server. A page script can at
 * most forge a history entry for its OWN origin and request a
 * confirmation window; it cannot answer that window, forge another
 * site's origin, backdate a receipt, or trigger fund movement. */
"use strict";
var KEY = "kiteguard.receipts.v1";
var MAX = 500;
var VERDICTS = { BLOCK: 1, QUEUE: 1 };
var ACTIONS = { blocked: 1, override: 1, continue: 1, reject: 1 };
function str(v, max) { return typeof v === "string" && v.length <= max ? v : null; }
function validateReceipt(r) {
  if (!r || typeof r !== "object" || Array.isArray(r)) return null;
  if (!VERDICTS[r.verdict] || !ACTIONS[r.action]) return null;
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
var secrets = {};  /* "tabId:frameId" -> secret hex */
var pending = {};  /* id -> {tabId, frameId, origin, spender, decision, windowId} */
function frameKey(sender) {
  return (sender && sender.tab ? sender.tab.id : "?") + ":" +
    (sender && typeof sender.frameId === "number" ? sender.frameId : 0);
}
function sha256Hex(text) {
  var data = new TextEncoder().encode(text);
  return crypto.subtle.digest("SHA-256", data).then(function (buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (b) {
      return (b < 16 ? "0" : "") + b.toString(16);
    }).join("");
  });
}
function proofFor(secret, id, proceed, override) {
  return sha256Hex(secret + "\n" + id + "\n" +
    (proceed ? "1" : "0") + "\n" + (override ? "1" : "0"));
}
function isExtensionPage(sender) {
  return !!(sender && sender.id === chrome.runtime.id &&
    typeof sender.url === "string" &&
    sender.url.indexOf("chrome-extension://" + chrome.runtime.id + "/") === 0);
}
function sendResult(entry, id, proceed, override) {
  var secret = secrets[entry.tabId + ":" + entry.frameId];
  if (!secret) return Promise.resolve(false);
  return proofFor(secret, id, proceed, override).then(function (proof) {
    return new Promise(function (resolve) {
      try {
        chrome.tabs.sendMessage(entry.tabId, {
          type: "kiteguard.confirm.result.v1", id: id,
          proceed: proceed, override: override, proof: proof
        }, { frameId: entry.frameId }, function () {
          void chrome.runtime.lastError;
          resolve(true);
        });
      } catch (e) { resolve(false); }
    });
  });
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
    var entry = pending[msg.id];
    if (!entry) { done({ ok: false, error: "unknown-confirm" }); return false; }
    if (msg.type === "kiteguard.confirm.get") {
      done({ ok: true, origin: entry.origin, spender: entry.spender,
             decision: entry.decision });
      return false;
    }
    var proceed = msg.proceed === true, override = msg.override === true;
    delete pending[msg.id];
    sendResult(entry, msg.id, proceed, override).then(function () {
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
  if (msg.type === "kiteguard.handshake.v1") {
    if (typeof msg.secret !== "string" || !/^[0-9a-f]{64}$/.test(msg.secret)) {
      done({ ok: false, error: "bad-secret" }); return false;
    }
    secrets[frameKey(sender)] = msg.secret;
    done({ ok: true });
    return false;
  }
  if (msg.type === "kiteguard.confirm.request.v1") {
    if (typeof msg.id !== "string" || !/^[0-9a-f]{32}$/.test(msg.id) ||
        !msg.decision || typeof msg.decision !== "object") {
      done({ ok: false, error: "bad-confirm" }); return false;
    }
    var senderOrigin = null;
    try { senderOrigin = new URL(sender.url).origin; } catch (e) {}
    if (!senderOrigin || senderOrigin !== msg.origin) {
      done({ ok: false, error: "origin-mismatch" }); return false;
    }
    if (!secrets[frameKey(sender)]) {
      done({ ok: false, error: "no-handshake" }); return false;
    }
    var d = msg.decision;
    var entry2 = {
      tabId: sender.tab.id,
      frameId: typeof sender.frameId === "number" ? sender.frameId : 0,
      origin: msg.origin,
      spender: typeof msg.spender === "string" ? msg.spender.slice(0, 64) : null,
      decision: {
        verdict: d.verdict === "block" ? "block" : "queue",
        title: str(d.title, 120) || "KiteGuard",
        reason: str(d.reason, 600) || "",
        lines: Array.isArray(d.lines)
          ? d.lines.slice(0, 12).map(function (l) { return String(l).slice(0, 300); })
          : [],
        rule: str(d.rule, 64) || "",
        policyVersion: str(d.policyVersion, 16) || ""
      },
      windowId: null
    };
    pending[msg.id] = entry2;
    try {
      chrome.windows.create({
        url: chrome.runtime.getURL("confirm.html") + "?id=" + msg.id,
        type: "popup", width: 460, height: 640, focused: true
      }, function (win) {
        if (chrome.runtime.lastError || !win) {
          delete pending[msg.id];
          done({ ok: false, error: "window-failed" });
          return;
        }
        entry2.windowId = win.id;
        done({ ok: true });
      });
    } catch (e) {
      delete pending[msg.id];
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
          delete pending[id];
          /* Owner closed the window without answering: reject. */
          sendResult(entry, id, false, false);
        }
      });
    });
  }
  if (chrome.tabs && chrome.tabs.onRemoved) {
    chrome.tabs.onRemoved.addListener(function (tabId) {
      Object.keys(secrets).forEach(function (k) {
        if (k.indexOf(tabId + ":") === 0) delete secrets[k];
      });
    });
  }
}
if (typeof globalThis !== "undefined") {
  globalThis.__kiteguardBackground = {
    validateReceipt: validateReceipt, handleMessage: handleMessage,
    KEY: KEY, MAX: MAX, _secrets: secrets, _pending: pending,
    proofFor: proofFor
  };
}
