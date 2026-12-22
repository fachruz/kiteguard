/* KiteGuard bridge content script (ISOLATED world) v1.0.8.
 * injected.js runs in the page MAIN world and cannot reach chrome.*.
 * At document_start it hands this bridge one end of a private
 * MessageChannel, exactly once. After that, confirmation requests,
 * results, and receipts travel only over that port plus
 * chrome.runtime — never over window.postMessage, which any page
 * script can forge. This bridge accepts the first channel only and
 * ignores every other window message, so a page loading later
 * cannot substitute its own channel or answer a confirmation.
 * The background worker recomputes the verdict from the request
 * snapshot; no page-supplied popup text crosses this bridge.
 * Honest limit: MAIN-world code shares a realm with the page; see
 * injected.js. KiteGuard warns on requests from cooperative sites
 * until the hostile-page test passes in real Chrome with MetaMask. */
"use strict";
(function () {
  var port = null;
  function toBackground(msg, cb) {
    try {
      chrome.runtime.sendMessage(msg, function (resp) {
        void chrome.runtime.lastError;
        if (cb) cb(resp);
      });
    } catch (e) { if (cb) cb(null); }
  }
  window.addEventListener("message", function (ev) {
    if (port) return; /* first channel only */
    if (ev.source !== window || ev.origin !== location.origin) return;
    var d = ev.data;
    if (!d || d.type !== "kiteguard.channel.v2") return;
    if (!ev.ports || !ev.ports[0]) return;
    port = ev.ports[0];
    port.onmessage = function (pev) {
      var m = pev && pev.data;
      if (!m || typeof m.type !== "string") return;
      if (m.type === "kiteguard.receipt.v2" && m.receipt) {
        toBackground({ type: "kiteguard.receipt.v1", receipt: m.receipt });
      } else if (m.type === "kiteguard.confirm.request.v2" &&
                 typeof m.nonce === "string" &&
                 typeof m.method === "string") {
        toBackground({
          type: "kiteguard.confirm.request.v2",
          nonce: m.nonce,
          origin: location.origin,
          method: m.method,
          params: m.params
        }, function (resp) {
          if (resp && resp.ok && port) {
            try {
              port.postMessage({
                type: "kiteguard.confirm.ack.v2", nonce: m.nonce
              });
            } catch (e) {}
          }
        });
      }
    };
    if (port.start) port.start();
    try { port.postMessage({ type: "kiteguard.channel.ack.v2" }); } catch (e) {}
  });
  /* Confirmation results come from the background worker only
   * (chrome.runtime messages cannot be sent by page scripts) and
   * are relayed over the private port, never window.postMessage. */
  try {
    chrome.runtime.onMessage.addListener(function (msg) {
      if (msg && msg.type === "kiteguard.confirm.result.v2" && port) {
        try {
          port.postMessage({
            type: "kiteguard.confirm.result.v2",
            nonce: msg.nonce,
            proceed: msg.proceed === true,
            override: msg.override === true,
            decision: msg.decision || null,
            spender: msg.spender || null
          });
        } catch (e) {}
      }
    });
  } catch (e) { /* extension reloaded: ignore */ }
})();
