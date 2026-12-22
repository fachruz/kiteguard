/* KiteGuard background service worker v1.0.5.
 * Only job: validate receipt messages from our own content-script bridge
 * and append them to chrome.storage.local. It accepts no commands, moves
 * no funds, holds no keys, and sends nothing to any server. A page script
 * can at most forge a history entry for its OWN origin in the user's
 * own browser (injected.js shares the page MAIN world, so no secret
 * can separate it from page scripts); sender-origin matching, fresh
 * timestamps, known policy versions, strict shape validation + caps
 * keep that bounded. Forged or real, a receipt triggers no action. */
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
function handleMessage(msg, sender, storage, done) {
  done = done || function () {};
  if (!msg || msg.type !== "kiteguard.receipt.v1") { done({ ok: false, error: "unknown-type" }); return false; }
  if (!sender || sender.id !== chrome.runtime.id || !sender.tab) { done({ ok: false, error: "bad-sender" }); return false; }
  var receipt = validateReceipt(msg.receipt);
  if (!receipt) { done({ ok: false, error: "bad-receipt" }); return false; }
  /* The receipt origin must be the origin of the tab that sent it:
   * a page cannot plant receipts pretending to come from another site. */
  var senderOrigin = null;
  try { senderOrigin = new URL(sender.url).origin; } catch (e) {}
  if (!senderOrigin || senderOrigin !== receipt.origin) { done({ ok: false, error: "origin-mismatch" }); return false; }
  /* Fresh only: no backdated or future-dated planting. */
  var ageMs = Date.now() - Date.parse(receipt.timestamp);
  if (!(ageMs >= -60000 && ageMs <= 10 * 60 * 1000)) { done({ ok: false, error: "stale-receipt" }); return false; }
  if (!/^1\.0\.[0-9]+$/.test(receipt.policyVersion)) { done({ ok: false, error: "bad-policy-version" }); return false; }
  storage.get(KEY, function (data) {
    var list = data && Array.isArray(data[KEY]) ? data[KEY] : [];
    list.push(receipt);
    if (list.length > MAX) list = list.slice(list.length - MAX);
    var obj = {}; obj[KEY] = list;
    storage.set(obj, function () { done({ ok: true, count: list.length }); });
  });
  return true;
}
if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
    return handleMessage(msg, sender, chrome.storage.local, sendResponse);
  });
}
if (typeof globalThis !== "undefined") {
  globalThis.__kiteguardBackground = { validateReceipt: validateReceipt, handleMessage: handleMessage, KEY: KEY, MAX: MAX };
}
