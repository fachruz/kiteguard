/* Bypass regression tests for the shared policy engine (docs/policy.js,
 * byte-identical to extension/policy.js; CI enforces the parity).
 * Run: node --test test/policy-bypass.test.cjs
 * Plain CommonJS so it runs without the TypeScript build. */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

/* docs/policy.js is a browser script under a "type":"module" package,
 * so require() returns an empty ESM namespace; load it in a vm instead. */
const vm = require("node:vm");
const sandbox = { console };
sandbox.window = sandbox; sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(__dirname, "../docs/policy.js"), "utf8"), sandbox);
const policy = sandbox.KiteGuardPolicy;
const TO = "0x1111111111111111111111111111111111111111";
const MAX_UINT256 = (2n ** 256n - 1n).toString();
const MAX_UINT160 = (2n ** 160n - 1n).toString();
const pad = (hex) => hex.replace(/^0x/, "").padStart(64, "0");
const addrWord = (a) => pad(a.toLowerCase());
const uintWord = (n) => BigInt(n).toString(16).padStart(64, "0");
const ev = (method, params, opts) =>
  policy.evaluate(method, params, "https://example-dex.xyz", opts);

test("policy copies are byte-identical", () => {
  const a = fs.readFileSync(path.join(__dirname, "../docs/policy.js"));
  const b = fs.readFileSync(path.join(__dirname, "../extension/policy.js"));
  assert.strictEqual(
    crypto.createHash("sha256").update(a).digest("hex"),
    crypto.createHash("sha256").update(b).digest("hex"));
  assert.strictEqual(policy.POLICY_VERSION, "1.0.5");
});

test("Permit2 max uint160 allowance nested in details -> BLOCK", () => {
  const typed = JSON.stringify({
    primaryType: "PermitSingle",
    message: {
      details: { token: TO, amount: MAX_UINT160, expiration: "9999999999", nonce: "0" },
      spender: TO, sigDeadline: "9999999999",
    },
  });
  const out = ev("eth_signTypedData_v4", [TO, typed]);
  assert.strictEqual(out.verdict, "block");
  assert.strictEqual(out.rule, "R_UNLIMITED_PERMIT");
});

test("Permit2 batch details array with max amount -> BLOCK", () => {
  const typed = JSON.stringify({
    primaryType: "PermitBatch",
    message: {
      details: [{ token: TO, amount: "1000000" }, { token: TO, amount: MAX_UINT160 }],
      spender: TO,
    },
  });
  assert.strictEqual(ev("eth_signTypedData_v4", [TO, typed]).verdict, "block");
});

test("DAI-style permit allowed:true -> BLOCK; allowed:false -> QUEUE", () => {
  const mk = (allowed) => JSON.stringify({
    primaryType: "Permit",
    message: { holder: TO, spender: TO, nonce: "0", expiry: "0", allowed },
  });
  const blocked = ev("eth_signTypedData_v4", [TO, mk(true)]);
  assert.strictEqual(blocked.verdict, "block");
  assert.strictEqual(blocked.rule, "R_UNLIMITED_PERMIT");
  assert.strictEqual(ev("eth_signTypedData_v4", [TO, mk(false)]).verdict, "queue");
});

test("increaseAllowance with max value -> BLOCK; limited -> QUEUE", () => {
  const data = (n) => "0x39509351" + addrWord(TO) + uintWord(n);
  const blocked = ev("eth_sendTransaction", [{ to: TO, value: "0x0", data: data(MAX_UINT256) }]);
  assert.strictEqual(blocked.verdict, "block");
  assert.strictEqual(blocked.rule, "R_UNLIMITED_APPROVAL");
  assert.strictEqual(
    ev("eth_sendTransaction", [{ to: TO, value: "0x0", data: data(1000000) }]).verdict,
    "queue");
});

test("unlimited approval inside wallet_sendCalls -> BLOCK", () => {
  const approveMax = "0x095ea7b3" + addrWord(TO) + uintWord(MAX_UINT256);
  const out = ev("wallet_sendCalls", [{
    version: "2.0.0", chainId: "0x2105",
    calls: [
      { to: TO, value: "0x0", data: "0xa9059cbb" + addrWord(TO) + uintWord(5000000) },
      { to: TO, value: "0x0", data: approveMax },
    ],
  }]);
  assert.strictEqual(out.verdict, "block");
  assert.strictEqual(out.rule, "R_UNLIMITED_APPROVAL");
});

test("wallet_sendCalls with only limited calls -> QUEUE", () => {
  const out = ev("wallet_sendCalls", [{
    calls: [{ to: TO, value: "0x0", data: "0x095ea7b3" + addrWord(TO) + uintWord(1000000) }],
  }]);
  assert.strictEqual(out.verdict, "queue");
});

test("eth_signTransaction -> BLOCK, never read-only ALLOW", () => {
  const out = ev("eth_signTransaction", [{ to: TO, value: "0x0" }]);
  assert.strictEqual(out.verdict, "block");
  assert.strictEqual(out.rule, "R_SIGN_TRANSACTION");
});

test("unknown methods QUEUE; read-only allowlist ALLOWs", () => {
  assert.strictEqual(ev("wallet_sendTransaction", [{ to: TO }]).verdict, "queue");
  assert.strictEqual(ev("eth_sendRawTransaction", ["0xdead"]).verdict, "queue");
  assert.strictEqual(ev("some_future_method", []).verdict, "queue");
  assert.strictEqual(ev("some_future_method", []).rule, "R_UNKNOWN_METHOD");
  for (const m of ["eth_chainId", "eth_accounts", "eth_call", "eth_getBalance",
                   "eth_blockNumber", "net_version", "wallet_getCapabilities"]) {
    assert.strictEqual(ev(m, []).verdict, "allow", m);
    assert.strictEqual(ev(m, []).rule, "R_READ_ONLY", m);
  }
});

test("baseline verdicts unchanged", () => {
  const transfer = "0xa9059cbb" + addrWord(TO) + uintWord(5000000);
  assert.strictEqual(
    ev("eth_sendTransaction", [{ to: TO, value: "0x0", data: transfer }],
       { amountUsd: 5, capUsd: 25 }).verdict, "allow");
  assert.strictEqual(
    ev("eth_sendTransaction", [{ to: TO, value: "0x0", data: transfer }],
       { amountUsd: 40, capUsd: 25 }).verdict, "block");
  /* extension mode: no USD known -> QUEUE, not auto-ALLOW */
  assert.strictEqual(
    ev("eth_sendTransaction", [{ to: TO, value: "0x0", data: transfer }]).verdict, "queue");
  assert.strictEqual(ev("eth_sign", [TO, "0x" + "ab".repeat(32)]).verdict, "block");
  assert.strictEqual(
    ev("eth_sendTransaction", [{ to: TO, value: "0x0",
      data: "0xa22cb465" + addrWord(TO) + uintWord(1) }]).verdict, "block");
});

test("all verdict strings are English", () => {
  const samples = [
    ev("eth_sign", [TO, "0x" + "ab".repeat(32)]),
    ev("eth_sendTransaction", [{ to: TO, value: "0x0",
      data: "0x095ea7b3" + addrWord(TO) + uintWord(1000000) }]),
    ev("eth_sendTransaction", [{ to: TO, value: "0x0",
      data: "0xa9059cbb" + addrWord(TO) + uintWord(5000000) }],
      { amountUsd: 5, capUsd: 25 }),
  ];
  for (const out of samples) {
    const text = out.title + " " + out.reason + " " + out.lines.join(" ");
    assert.ok(!/\b(Berhenti|Tunggu|Situs|Metode|Tujuan|Jenis|Nilai|Aturan)\b/.test(text), text);
  }
});

test("read-only provider-state methods -> ALLOW, not QUEUE", () => {
  for (const m of ["metamask_getProviderState", "wallet_getCallsStatus", "eth_accounts", "wallet_getCapabilities"]) {
    const out = ev(m, []);
    assert.strictEqual(out.verdict, "allow", m);
    assert.strictEqual(out.rule, "R_READ_ONLY", m);
  }
  // unknown methods still QUEUE: allowlist stays explicit
  assert.strictEqual(ev("metamask_unknownThing", []).verdict, "queue");
});

test("Object.prototype pollution cannot make guarded methods read-only (round 4)", () => {
  /* Pollute the realm the policy was loaded in, as a hostile page
   * would: Object.prototype.eth_sendTransaction = 1. */
  vm.runInContext("Object.prototype.eth_sendTransaction = 1;" +
    "Object.prototype.eth_sign = 1;", sandbox);
  try {
    const tx = { to: TO, value: "0x0",
      data: "0x095ea7b3" + addrWord(TO) + "f".repeat(64) };
    const out = ev("eth_sendTransaction", [tx]);
    assert.strictEqual(out.verdict, "block");
    assert.strictEqual(out.rule, "R_UNLIMITED_APPROVAL");
    assert.strictEqual(ev("eth_sign", ["0x00", TO]).verdict, "block");
    assert.strictEqual(ev("eth_chainId", []).verdict, "allow");
    assert.strictEqual(Object.getPrototypeOf(policy.READ_ONLY), null);
    assert.strictEqual(Object.getPrototypeOf(policy.GUARDED), null);
  } finally {
    vm.runInContext("delete Object.prototype.eth_sendTransaction;" +
      "delete Object.prototype.eth_sign;", sandbox);
  }
});

test("increaseApproval / DAI on-chain permit / multicall-wrapped approve -> BLOCK (round 5)", () => {
  const inc = (n) => "0xd73dd623" + addrWord(TO) + uintWord(n);
  assert.strictEqual(ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: inc(MAX_UINT256) }]).verdict, "block");
  assert.strictEqual(ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: inc(1000000) }]).verdict, "queue");
  const dai = (allowed) => "0x8fcbaf0c" + addrWord(TO) + addrWord(TO) +
    uintWord(0) + uintWord(0) + uintWord(allowed ? 1 : 0) +
    uintWord(27) + "ab".repeat(32) + "cd".repeat(32);
  const daiBlocked = ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: dai(true) }]);
  assert.strictEqual(daiBlocked.verdict, "block");
  assert.strictEqual(daiBlocked.rule, "R_UNLIMITED_PERMIT");
  assert.strictEqual(ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: dai(false) }]).verdict, "queue");
  /* multicall(bytes[]) wrapping an unlimited approve */
  const inner = ("095ea7b3" + addrWord(TO) + "f".repeat(64));
  const innerBytes = inner.length / 2;
  const padBytes = (hex) => hex + "0".repeat((64 - (hex.length % 64)) % 64);
  const multicall = "0xac9650d8" + uintWord(32) + uintWord(1) + uintWord(32) +
    uintWord(innerBytes) + padBytes(inner);
  const mc = ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: multicall }]);
  assert.strictEqual(mc.verdict, "block");
  assert.strictEqual(mc.rule, "R_UNLIMITED_APPROVAL");
  const multicallDeadline = "0x5ae401dc" + uintWord(9999999999) + uintWord(64) +
    uintWord(1) + uintWord(32) + uintWord(innerBytes) + padBytes(inner);
  assert.strictEqual(ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: multicallDeadline }]).verdict, "block");
  /* limited inner approve -> QUEUE, undecodable multicall -> QUEUE */
  const innerLimited = "095ea7b3" + addrWord(TO) + uintWord(1000000);
  const mcLimited = "0xac9650d8" + uintWord(32) + uintWord(1) + uintWord(32) +
    uintWord(innerLimited.length / 2) + padBytes(innerLimited);
  assert.strictEqual(ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: mcLimited }]).verdict, "queue");
  assert.strictEqual(ev("eth_sendTransaction",
    [{ to: TO, value: "0x0", data: "0xac9650d8" + uintWord(32) }]).verdict, "queue");
});

test("replacing Function.prototype.call after load cannot flip read-only (round 5)", () => {
  vm.runInContext(
    "globalThis.__origCall = Function.prototype.call;" +
    "Function.prototype.call = function () { return true; };", sandbox);
  try {
    const tx = { to: TO, value: "0x0",
      data: "0x095ea7b3" + addrWord(TO) + "f".repeat(64) };
    assert.strictEqual(ev("eth_sendTransaction", [tx]).verdict, "block");
    assert.strictEqual(ev("eth_chainId", []).verdict, "allow");
  } finally {
    vm.runInContext(
      "Function.prototype.call = globalThis.__origCall;", sandbox);
  }
});
