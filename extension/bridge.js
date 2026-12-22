/* KiteGuard bridge content script (ISOLATED world) v1.0.5.
 * injected.js runs in the page MAIN world and cannot reach chrome.* APIs.
 * It posts receipt records via window.postMessage; this bridge forwards
 * only messages with the exact receipt type to the background worker,
 * which re-validates everything (sender tab origin must match the
 * receipt origin, timestamp must be fresh). Honest limit: injected.js
 * runs in the page MAIN world, so a page script can still forge a
 * well-formed receipt for its OWN origin; it cannot forge another
 * site's origin, backdate one, or trigger any action or fund movement.
 * Receipts are unsigned local records; the seal only proves a package
 * is unchanged after its head hash is published. */
"use strict";
(function () {
  window.addEventListener("message", function (ev) {
    if (ev.source !== window || ev.origin !== location.origin) return;
    var d = ev.data;
    if (!d || d.type !== "kiteguard.receipt.v1" || !d.receipt) return;
    try {
      chrome.runtime.sendMessage({ type: "kiteguard.receipt.v1", receipt: d.receipt }, function () {
        void chrome.runtime.lastError; /* history is best-effort; never break the page */
      });
    } catch (e) { /* extension reloaded: ignore */ }
  });
})();
