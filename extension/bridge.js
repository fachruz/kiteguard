/* KiteGuard bridge content script (ISOLATED world) v1.0.6.
 * injected.js runs in the page MAIN world and cannot reach chrome.*.
 * This bridge forwards, to the background worker only:
 *  - the document_start secret handshake (so confirmation results
 *    can carry a proof the page cannot forge),
 *  - receipt records (re-validated by the background),
 *  - confirmation requests (the background opens the extension-owned
 *    confirm.html window; the page has no DOM there to click).
 * And back into the page: handshake/confirm acknowledgements and
 * proof-carrying confirmation results from the background.
 * Honest limits: a page can still forge a receipt for its OWN
 * origin, and can postMessage fake confirmation results — those are
 * ignored by injected.js unless they carry the secret proof. */
"use strict";
(function () {
  function postToPage(msg) {
    try { window.postMessage(msg, location.origin); } catch (e) {}
  }
  window.addEventListener("message", function (ev) {
    if (ev.source !== window || ev.origin !== location.origin) return;
    var d = ev.data;
    if (!d || typeof d.type !== "string") return;
    try {
      if (d.type === "kiteguard.receipt.v1" && d.receipt) {
        chrome.runtime.sendMessage(
          { type: "kiteguard.receipt.v1", receipt: d.receipt },
          function () { void chrome.runtime.lastError; });
      } else if (d.type === "kiteguard.handshake.v1" &&
                 typeof d.secret === "string") {
        chrome.runtime.sendMessage(
          { type: "kiteguard.handshake.v1", secret: d.secret },
          function (resp) {
            void chrome.runtime.lastError;
            if (resp && resp.ok) {
              postToPage({ type: "kiteguard.handshake.ack.v1" });
            }
          });
      } else if (d.type === "kiteguard.confirm.request.v1" &&
                 typeof d.id === "string" && d.decision) {
        chrome.runtime.sendMessage({
          type: "kiteguard.confirm.request.v1",
          id: d.id, origin: d.origin, spender: d.spender,
          decision: d.decision
        }, function (resp) {
          void chrome.runtime.lastError;
          if (resp && resp.ok) {
            postToPage({ type: "kiteguard.confirm.ack.v1", id: d.id });
          }
        });
      }
    } catch (e) { /* extension reloaded: ignore */ }
  });
  /* Confirmation results come from the background worker only
   * (chrome.runtime messages cannot be sent by page scripts). */
  try {
    chrome.runtime.onMessage.addListener(function (msg) {
      if (msg && msg.type === "kiteguard.confirm.result.v1") {
        postToPage({
          type: "kiteguard.confirm.result.v1", id: msg.id,
          proceed: msg.proceed === true, override: msg.override === true,
          proof: msg.proof
        });
      }
    });
  } catch (e) { /* extension reloaded: ignore */ }
})();
