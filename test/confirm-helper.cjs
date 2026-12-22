/* Test helper: simulates the isolated bridge + background +
 * extension confirmation window for injected.js tests.
 * Round 4 architecture: injected.js opens a private MessageChannel
 * at document_start and hands port2 over exactly once via
 * window.postMessage transfer. This harness plays the bridge: it
 * takes that port, acks over it, captures confirm requests and
 * receipts from it, and answers over it — exactly the channel a
 * hostile page cannot address. Forged window.postMessage results
 * (dispatch) must be ignored by injected.js. */
"use strict";
const fs = require("fs"), path = require("path"), vm = require("vm");
const root = path.join(__dirname, "..");

/* Policy for attaching the background-computed decision to captured
 * confirm requests, as background.js would compute it. */
const policySandbox = { console, TextDecoder, BigInt, JSON, Math, Date };
policySandbox.window = policySandbox;
vm.createContext(policySandbox);
vm.runInContext(fs.readFileSync(path.join(root, "extension/policy.js"), "utf8"),
  policySandbox);
const policy = policySandbox.KiteGuardPolicy;

function makePortPair() {
  const a = { onmessage: null, _peer: null,
    postMessage(msg) {
      const peer = this._peer;
      if (peer.onmessage) peer.onmessage({ data: msg });
    },
    start() {} };
  const b = { onmessage: null, _peer: a,
    postMessage(msg) {
      const peer = this._peer;
      if (peer.onmessage) peer.onmessage({ data: msg });
    },
    start() {} };
  a._peer = b;
  return { port1: a, port2: b };
}

function installConfirmHarness(sandbox) {
  sandbox.listeners = [];
  sandbox.addEventListener = (type, fn) => {
    if (type === "message") sandbox.listeners.push(fn);
  };
  sandbox.crypto = require("node:crypto").webcrypto;
  sandbox.setTimeout = (fn, ms) => { const t = setTimeout(fn, ms); t.unref(); return t; };
  sandbox.clearTimeout = clearTimeout;
  sandbox.MessageChannel = function () { return makePortPair(); };
  sandbox.posted = [];        /* window.postMessage calls (channel handover) */
  sandbox.channelPosted = []; /* messages arriving over the private port */
  sandbox.__bridgePort = null;
  sandbox.postMessage = (msg, origin, transfer) => {
    sandbox.posted.push({ msg, origin, transfer });
    if (msg && msg.type === "kiteguard.channel.v2" &&
        transfer && transfer[0] && !sandbox.__bridgePort) {
      sandbox.__bridgePort = transfer[0];
      sandbox.__bridgePort.onmessage = (ev) => {
        sandbox.channelPosted.push({ msg: ev.data });
      };
      sandbox.__bridgePort.postMessage({ type: "kiteguard.channel.ack.v2" });
    }
  };
  return sandbox;
}
function dispatch(sandbox, data) {
  const ev = { source: sandbox.__vmWindow || sandbox.window,
               origin: sandbox.location.origin, data };
  sandbox.listeners.slice().forEach((fn) => fn(ev));
}
function confirmRequests(sandbox) {
  return sandbox.channelPosted
    .filter((p) => p.msg.type === "kiteguard.confirm.request.v2")
    .map((p) => {
      const req = p.msg;
      /* Background recomputes the verdict from the snapshot. */
      req.decision = policy.evaluate(req.method, req.params,
        sandbox.location.origin);
      return req;
    });
}
function lastConfirm(sandbox) {
  const reqs = confirmRequests(sandbox);
  return reqs[reqs.length - 1];
}
async function answerConfirm(sandbox, proceed, override) {
  sandbox.__answeredConfirms = sandbox.__answeredConfirms || 0;
  let req = null;
  for (let i = 0; i < 400; i++) {
    const reqs = confirmRequests(sandbox);
    if (reqs.length > sandbox.__answeredConfirms) {
      req = reqs[sandbox.__answeredConfirms];
      break;
    }
    await new Promise((r) => setImmediate(r));
  }
  if (!req) throw new Error("no confirm request over private channel");
  sandbox.__answeredConfirms++;
  sandbox.__bridgePort.postMessage({
    type: "kiteguard.confirm.ack.v2", nonce: req.nonce });
  sandbox.__bridgePort.postMessage({
    type: "kiteguard.confirm.result.v2", nonce: req.nonce,
    proceed: !!proceed, override: !!override,
    decision: {
      verdict: req.decision.verdict, rule: req.decision.rule,
      reason: req.decision.reason, policyVersion: req.decision.policyVersion,
    },
    spender: null,
  });
  return req;
}
function receiptsPosted(sandbox) {
  return sandbox.channelPosted.filter(
    (p) => p.msg.type === "kiteguard.receipt.v2");
}
module.exports = { installConfirmHarness, dispatch, lastConfirm,
                   answerConfirm, receiptsPosted, confirmRequests };
