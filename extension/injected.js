/* KiteGuard Chrome extension v1.0.5 (policy v1.0.2)
 * Decisions come from policy.js (the exact same file as the public
 * try-it page, byte-identical). This file wraps every wallet-provider entry point
 * (request, legacy send, legacy sendAsync), shows the QUEUE/BLOCK popup, and forwards or rejects.
 * BLOCK is the default: forwarding a blocked request needs a deliberate
 * two-step override ("I understand the risk" -> second warning ->
 * "Continue anyway"). Every BLOCK, override, and QUEUE decision is
 * recorded as a receipt in chrome.storage.local via the bridge +
 * background worker, viewable on the extension history page.
 * Nothing is sent to any server.
 * No keys, and the extension itself never sends funds.
 */
(function () {
  "use strict";
  if (window.__kiteguardInstalled) return;
  window.__kiteguardInstalled = true;
  var policy = window.KiteGuardPolicy;
  if (!policy) return; /* policy.js must load first (manifest) */
  var READ_ONLY = policy.READ_ONLY || {};
  function evaluate(method, params, origin) {
    return policy.evaluate(method, params, origin);
  }
  window.__kiteguardEvaluate = evaluate;

  /* Receipts: kept in memory here and posted to the ISOLATED-world
   * bridge, which forwards them to the background worker for central
   * storage in chrome.storage.local. Old per-origin localStorage
   * receipts (v1.0.2) are left where they are, not migrated.
   * Never sent to any server. */
  var receipts = [];
  window.__kiteguardReceipts = receipts;
  function logReceipt(r) {
    receipts.push(r);
    try { window.postMessage({ type: "kiteguard.receipt.v1", receipt: r }, location.origin); } catch (e) {}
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

  /* Popup overlay. Resolves {proceed, override}. */
  function askUser(decision, spender) {
    return new Promise(function (resolve) {
      var host = document.createElement("div");
      host.style.cssText = "position:fixed;inset:0;z-index:2147483647;background:rgba(10,12,20,.55);display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif";
      var card = document.createElement("div");
      var isBlock = decision.verdict === "block";
      card.style.cssText = "background:#fff;color:#14161f;max-width:420px;width:92%;border-radius:16px;padding:20px;box-shadow:0 18px 50px rgba(0,0,0,.35)";
      var h = document.createElement("div");
      h.textContent = "🛡 KiteGuard — " + decision.title;
      h.style.cssText = "font-weight:800;font-size:18px;color:" + (isBlock ? "#c81e1e" : "#b45309");
      var p = document.createElement("p");
      p.textContent = decision.reason;
      p.style.cssText = "font-size:14px;line-height:1.5;margin:10px 0";
      var pre = document.createElement("div");
      pre.textContent = decision.lines.join("\n") + "\nRule: " + decision.rule + " · policy v" + decision.policyVersion;
      pre.style.cssText = "font-size:12px;white-space:pre-wrap;word-break:break-all;background:#f3f4f6;border-radius:10px;padding:10px;margin:0 0 14px";
      var row = document.createElement("div");
      row.style.cssText = "display:flex;gap:10px;justify-content:flex-end";
      function btn(label, bg, val) {
        var b = document.createElement("button");
        b.textContent = label;
        b.style.cssText = "border:0;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;background:" + bg + ";color:#fff";
        b.onclick = function () { host.remove(); resolve(val); };
        return b;
      }
      if (isBlock) {
        row.appendChild(btn("Close — do not forward", "#c81e1e", { proceed: false, override: false }));
      } else {
        row.appendChild(btn("Reject", "#6b7280", { proceed: false, override: false }));
        row.appendChild(btn("Continue to wallet", "#15803d", { proceed: true, override: false }));
      }
      card.appendChild(h); card.appendChild(p); card.appendChild(pre); card.appendChild(row);
      if (isBlock) {
        var warn = document.createElement("div");
        warn.style.cssText = "display:none;margin-top:14px;border:1px solid #fca5a5;background:#fef2f2;border-radius:10px;padding:12px;font-size:13px;line-height:1.5";
        var wt = document.createElement("div");
        wt.textContent =
          "Second warning. Spender: " + (spender || "see details above") + ". " +
          "If you continue, the original request goes to your wallet exactly as the site sent it, " +
          "and MetaMask is the final signer. An approval with no limit lets that spender take " +
          "the approved token from your wallet at any time, in any amount, until you revoke it. " +
          "Safer path: close this, and in the site choose a limited approval for only the amount " +
          "this transaction needs. Continuing records an override receipt in this browser " +
          "(verdict, rule, time, site, spender), viewable on the KiteGuard history page — " +
          "it is not sent to any server.";
        warn.appendChild(wt);
        var wrow = document.createElement("div");
        wrow.style.cssText = "display:flex;gap:10px;justify-content:flex-end;margin-top:10px";
        var anyway = document.createElement("button");
        anyway.textContent = "Continue anyway";
        anyway.style.cssText = "border:0;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;background:#7f1d1d;color:#fff";
        anyway.onclick = function () { host.remove(); resolve({ proceed: true, override: true }); };
        wrow.appendChild(anyway);
        warn.appendChild(wrow);
        var link = document.createElement("a");
        link.textContent = "I understand the risk";
        link.href = "#";
        link.style.cssText = "display:inline-block;margin-top:12px;font-size:12px;color:#6b7280;text-decoration:underline;cursor:pointer";
        link.onclick = function (ev) {
          if (ev && ev.preventDefault) ev.preventDefault();
          warn.style.display = "block";
          link.style.display = "none";
        };
        card.appendChild(link);
        card.appendChild(warn);
      }
      host.appendChild(card);
      (document.body || document.documentElement).appendChild(host);
    });
  }

  var wrapped = new WeakSet();
  /* Core guard: resolves when the request may proceed to the wallet,
   * throws a 4001 error when KiteGuard/owner stops it. ALLOW and
   * read-only methods pass without a popup or receipt. */
  function guard(method, params) {
    if (READ_ONLY[method]) return Promise.resolve();
    var decision = evaluate(method, params, location.origin);
    if (decision.verdict === "allow") return Promise.resolve();
    var spender = extractSpender(method, params);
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
        var err = new Error("KiteGuard " + decision.verdict.toUpperCase() + ": " + decision.reason);
        err.code = 4001;
        throw err;
      }
    });
  }
  function guardAll(requests) {
    var chain = Promise.resolve();
    requests.forEach(function (r) {
      chain = chain.then(function () { return guard(r && r.method, r && r.params); });
    });
    return chain;
  }
  function define(provider, name, value) {
    try { provider[name] = value; }
    catch (e) {
      try { Object.defineProperty(provider, name, { value: value, writable: true, configurable: true }); }
      catch (e2) { /* locked provider: cannot guard from here */ }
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
        return guard(args && args.method, args && args.params)
          .then(function () { return original(args); });
      });
    }
    /* Legacy MetaMask entry points. Sites could otherwise call
     * send({method:"eth_sendTransaction"}) or
     * sendAsync({method:"eth_sign"}, cb) and skip the popup entirely
     * (external review, 22 Dec 2026). Same policy, popup, receipt. */
    if (typeof provider.send === "function") {
      var originalSend = provider.send.bind(provider);
      define(provider, "send", function (payload, callback) {
        var requests, isStringForm = typeof payload === "string";
        if (isStringForm) requests = [{ method: payload, params: callback }];
        else requests = Array.isArray(payload) ? payload : [payload];
        var allReadOnly = requests.every(function (r) { return READ_ONLY[r && r.method]; });
        if (allReadOnly) return originalSend(payload, callback);
        var guarded = guardAll(requests).then(function () {
          return originalSend(payload, callback);
        });
        if (!isStringForm && typeof callback === "function") {
          guarded.catch(function (err) { callback(err, null); });
          return undefined;
        }
        return guarded;
      });
    }
    if (typeof provider.sendAsync === "function") {
      var originalSendAsync = provider.sendAsync.bind(provider);
      define(provider, "sendAsync", function (payload, callback) {
        var requests = Array.isArray(payload) ? payload : [payload];
        var allReadOnly = requests.every(function (r) { return READ_ONLY[r && r.method]; });
        if (allReadOnly) return originalSendAsync(payload, callback);
        guardAll(requests).then(function () {
          originalSendAsync(payload, callback);
        }).catch(function (err) {
          if (typeof callback === "function") callback(err, null);
        });
        return undefined;
      });
    }
  }

  function scan() {
    if (window.ethereum) {
      wrapProvider(window.ethereum);
      if (Array.isArray(window.ethereum.providers)) window.ethereum.providers.forEach(wrapProvider);
    }
    if (window.bitkeep && window.bitkeep.ethereum) wrapProvider(window.bitkeep.ethereum);
    if (window.bitget && window.bitget.ethereum) wrapProvider(window.bitget.ethereum);
  }
  window.addEventListener("eip6963:announceProvider", function (ev) {
    if (ev.detail && ev.detail.provider) wrapProvider(ev.detail.provider);
  });
  scan();
  var tries = 0;
  var timer = setInterval(function () { scan(); if (++tries > 100) clearInterval(timer); }, 100);
})();
