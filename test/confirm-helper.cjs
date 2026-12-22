/* Test helper: simulates the isolated bridge + background +
 * extension confirmation window for injected.js tests. Captures the
 * document_start handshake secret and confirm requests from
 * sandbox.posted, and answers with a proof-carrying result exactly
 * as background.js computes it. */
"use strict";
const crypto = require("node:crypto");

function installConfirmHarness(sandbox) {
  sandbox.listeners = [];
  sandbox.addEventListener = (type, fn) => {
    if (type === "message") sandbox.listeners.push(fn);
  };
  sandbox.crypto = crypto.webcrypto;
  sandbox.setTimeout = (fn, ms) => { const t = setTimeout(fn, ms); t.unref(); return t; };
  sandbox.clearTimeout = clearTimeout;
  sandbox.posted = [];
  sandbox.postMessage = (msg, origin) => { sandbox.posted.push({ msg, origin }); };
  return sandbox;
}
function dispatch(sandbox, data) {
  const ev = { source: sandbox.__vmWindow || sandbox.window, origin: sandbox.location.origin, data };
  sandbox.listeners.slice().forEach((fn) => fn(ev));
}
function secretOf(sandbox) {
  const h = sandbox.posted.find((p) => p.msg.type === "kiteguard.handshake.v1");
  return h && h.msg.secret;
}
function ackHandshake(sandbox) {
  dispatch(sandbox, { type: "kiteguard.handshake.ack.v1" });
}
function lastConfirm(sandbox) {
  const reqs = sandbox.posted.filter(
    (p) => p.msg.type === "kiteguard.confirm.request.v1");
  return reqs[reqs.length - 1] && reqs[reqs.length - 1].msg;
}
function proof(secret, id, proceed, override) {
  return crypto.createHash("sha256")
    .update(secret + "\n" + id + "\n" + (proceed ? "1" : "0") +
            "\n" + (override ? "1" : "0"))
    .digest("hex");
}
/* Answer the next unanswered confirmation as the extension window
 * would. Async: waits until the confirm request has been posted
 * (guardAll chains are asynchronous). */
async function answerConfirm(sandbox, proceed, override) {
  sandbox.__answeredConfirms = sandbox.__answeredConfirms || 0;
  let req = null;
  for (let i = 0; i < 200; i++) {
    const reqs = sandbox.posted.filter(
      (p) => p.msg.type === "kiteguard.confirm.request.v1");
    if (reqs.length > sandbox.__answeredConfirms) {
      req = reqs[sandbox.__answeredConfirms].msg;
      break;
    }
    await new Promise((r) => setImmediate(r));
  }
  if (!req) throw new Error("no confirm request posted");
  sandbox.__answeredConfirms++;
  dispatch(sandbox, { type: "kiteguard.confirm.ack.v1", id: req.id });
  dispatch(sandbox, {
    type: "kiteguard.confirm.result.v1", id: req.id,
    proceed: !!proceed, override: !!override,
    proof: proof(secretOf(sandbox), req.id, !!proceed, !!override),
  });
  return req;
}
function receiptsPosted(sandbox) {
  return sandbox.posted.filter((p) => p.msg.type === "kiteguard.receipt.v1");
}
module.exports = { installConfirmHarness, dispatch, secretOf, ackHandshake,
                   lastConfirm, proof, answerConfirm, receiptsPosted };
