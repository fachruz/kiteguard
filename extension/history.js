/* KiteGuard receipt history page v1.0.3. Reads chrome.storage.local only. */
"use strict";
var KEY = "kiteguard.receipts.v1";
function newestFirst(list) { return (Array.isArray(list) ? list.slice() : []).reverse(); }
function toExport(list) {
  return JSON.stringify({ exportedAt: new Date().toISOString(), receipts: newestFirst(list) }, null, 2);
}
function toSealPackage(list) {
  /* Seal-ready package for the OpenServ audit graph, prepared only when
   * the user clicks. Direct delivery is NOT connected yet: this function
   * only builds the JSON; nothing is sent to any server. */
  return JSON.stringify({
    kind: "kiteguard.receipt-seal-package",
    version: 1,
    preparedAt: new Date().toISOString(),
    delivery: "not-connected",
    note: "Prepared at the user's request. Direct delivery to the OpenServ audit graph is not connected yet; this package has not been sent anywhere.",
    receipts: newestFirst(list)
  }, null, 2);
}
function entryText(r) {
  return r.verdict + " · " + r.action + (r.override ? " · override" : "") +
    " · " + r.rule + " · policy v" + r.policyVersion + "\n" +
    r.timestamp + "\n" + r.origin + "\n" + r.method +
    (r.spender ? " · spender/destination " + r.spender : "");
}
if (typeof document !== "undefined" && typeof chrome !== "undefined" && chrome.storage) {
  var listEl = document.getElementById("list");
  function render(list) {
    var items = newestFirst(list);
    listEl.textContent = "";
    if (!items.length) {
      var p = document.createElement("p"); p.className = "empty";
      p.textContent = "No receipts yet. BLOCK, override, and QUEUE decisions will appear here.";
      listEl.appendChild(p); return;
    }
    items.forEach(function (r) {
      var d = document.createElement("div"); d.className = "entry";
      var head = document.createElement("div");
      var v = document.createElement("span"); v.className = "verdict " + r.verdict; v.textContent = r.verdict;
      head.appendChild(v);
      head.appendChild(document.createTextNode(" · " + r.action + (r.override ? " · override" : "") +
        " · " + r.rule + " · policy v" + r.policyVersion));
      var body = document.createElement("div");
      body.textContent = r.timestamp + " · " + r.origin + " · " + r.method +
        (r.spender ? " · spender/destination " + r.spender : "");
      d.appendChild(head); d.appendChild(body); listEl.appendChild(d);
    });
  }
  function load() { chrome.storage.local.get(KEY, function (d) { render(d && d[KEY]); }); }
  document.getElementById("export").onclick = function () {
    chrome.storage.local.get(KEY, function (d) {
      var blob = new Blob([toExport(d && d[KEY])], { type: "application/json" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "kiteguard-receipts.json";
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
  };
  document.getElementById("seal").onclick = function () {
    chrome.storage.local.get(KEY, function (d) {
      var blob = new Blob([toSealPackage(d && d[KEY])], { type: "application/json" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "kiteguard-seal-package.json";
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
  };
  document.getElementById("clear").onclick = function () {
    if (!confirm("Delete all KiteGuard receipts stored in this browser?")) return;
    chrome.storage.local.remove(KEY, load);
  };
  load();
}
if (typeof globalThis !== "undefined") {
  globalThis.__kiteguardHistory = { newestFirst: newestFirst, toExport: toExport, toSealPackage: toSealPackage, entryText: entryText, KEY: KEY };
}
