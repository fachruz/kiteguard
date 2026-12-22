/* KiteGuard confirmation window (extension page) v1.0.7.
 * The owner answers QUEUE/BLOCK here. The text shown was built by
 * the background worker from the request snapshot itself, never
 * supplied by the page. BLOCK override stays two-step: "I
 * understand the risk" -> second warning naming the spender ->
 * "Continue anyway". The answer goes to the background worker,
 * which relays it over the private document_start channel. */
"use strict";
(function () {
  var id = new URLSearchParams(location.search).get("id");
  function $(x) { return document.getElementById(x); }
  function decide(proceed, override) {
    chrome.runtime.sendMessage(
      { type: "kiteguard.confirm.decide", id: id,
        proceed: proceed, override: override },
      function () { void chrome.runtime.lastError; window.close(); });
  }
  function button(label, cls, proceed, override) {
    var b = document.createElement("button");
    b.textContent = label;
    b.className = cls;
    b.onclick = function () { decide(proceed, override); };
    return b;
  }
  chrome.runtime.sendMessage(
    { type: "kiteguard.confirm.get", id: id },
    function (resp) {
      void chrome.runtime.lastError;
      if (!resp || !resp.ok) {
        $("title").textContent = "🛡 KiteGuard — request expired";
        $("reason").textContent =
          "This confirmation is no longer pending. The request was not forwarded.";
        return;
      }
      var d = resp.decision, isBlock = d.verdict === "block";
      $("title").textContent = "🛡 KiteGuard — " + d.title;
      $("title").className = isBlock ? "block" : "queue";
      $("reason").textContent = d.reason;
      $("details").textContent =
        (d.lines || []).join("\n") +
        "\nRule: " + d.rule + " · policy v" + d.policyVersion +
        "\nSite: " + resp.origin;
      var actions = $("actions");
      if (isBlock) {
        actions.appendChild(button("Close — do not forward", "close", false, false));
        var risk = $("risk");
        risk.hidden = false;
        $("warn-text").textContent =
          "Second warning. Spender: " + (resp.spender || "see details above") + ". " +
          "If you continue, the snapshotted request goes to your wallet exactly as " +
          "evaluated, and MetaMask is the final signer. An approval with no limit " +
          "lets that spender take the approved token from your wallet at any time, " +
          "in any amount, until you revoke it. Safer path: close this, and in the " +
          "site choose a limited approval for only the amount this transaction " +
          "needs. Continuing records an override receipt in this browser " +
          "(verdict, rule, time, site, spender), viewable on the KiteGuard " +
          "history page — it is not sent to any server.";
        risk.onclick = function (ev) {
          ev.preventDefault();
          $("warn").style.display = "block";
          risk.style.display = "none";
        };
        $("anyway").onclick = function () { decide(true, true); };
      } else {
        actions.appendChild(button("Reject", "reject", false, false));
        actions.appendChild(button("Continue to wallet", "continue", true, false));
      }
    });
})();
