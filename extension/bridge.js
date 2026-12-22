/* KiteGuard bridge content script (ISOLATED world) v1.0.3.
 * injected.js runs in the page MAIN world and cannot reach chrome.* APIs.
 * It posts receipt records via window.postMessage; this bridge forwards
 * only messages with the exact receipt type to the background worker,
 * which re-validates everything. No other page message is acted on. */
"use strict";
(function () {
  window.addEventListener("message", function (ev) {
    if (ev.source !== window) return;
    var d = ev.data;
    if (!d || d.type !== "kiteguard.receipt.v1" || !d.receipt) return;
    try {
      chrome.runtime.sendMessage({ type: "kiteguard.receipt.v1", receipt: d.receipt }, function () {
        void chrome.runtime.lastError; /* history is best-effort; never break the page */
      });
    } catch (e) { /* extension reloaded: ignore */ }
  });
})();
