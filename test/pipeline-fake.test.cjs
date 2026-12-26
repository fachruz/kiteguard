/** Pipeline tests with a fake 402 server + fake kpass. No money moves.
 * Run after build: node --test test/pipeline-fake.test.cjs */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const { spawn } = require("node:child_process");

const PAYTO = "0x127462e296fac1a7f5cf33ba57bb2f0fff5cd0b6";
const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const legitOption = { maxAmountRequired: "1000", payTo: PAYTO, asset: ASSET,
  network: "eip155:8453", description: "token price lookup, one-time" };

function harness(accepts) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kg-pipe-"));
  const countFile = path.join(dir, "kpass-calls");
  const fakeKpass = path.join(dir, "fake-kpass.cjs");
  fs.writeFileSync(fakeKpass, `#!/usr/bin/env node
const fs = require("node:fs");
const countFile = process.env.FAKE_KPASS_COUNT;
const n = fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, "utf8")) : 0;
fs.writeFileSync(countFile, String(n + 1));
const finish = () => {
  if (process.env.FAKE_KPASS_FAIL === "1") { console.error("fake kpass failure"); process.exit(1); }
  console.log(JSON.stringify({ payment: { transaction_hash: "0xfake", status_code: 200 } }));
};
const delay = Number(process.env.FAKE_KPASS_DELAY_MS || 0);
if (delay) setTimeout(finish, delay); else finish();
`);
  fs.chmodSync(fakeKpass, 0o755);
  const server = http.createServer((req, res) => {
    res.writeHead(402, { "content-type": "application/json" });
    res.end(JSON.stringify({ accepts }));
  });
  return { dir, countFile, fakeKpass, server,
    statePath: path.join(dir, "state.json"),
    calls: () => (fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, "utf8")) : 0) };
}

async function runPipeline(h, extraEnv = {}) {
  if (!h.server.listening) await new Promise((r) => h.server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${h.server.address().port}/v1/price/token`;
  return new Promise((resolveRun) => {
    const child = spawn(process.execPath,
      ["dist/src/agent-pipeline.js", "--live", "--receipt", path.join(h.dir, `receipt-${Date.now()}-${Math.random()}.json`)],
      { cwd: path.join(__dirname, ".."),
        env: { ...process.env, KITEGUARD_SERVICE_URL: url, KPASS_BIN: h.fakeKpass,
          KPASS_SESSION_ID: "fake-session", KITEGUARD_STATE: h.statePath,
          FAKE_KPASS_COUNT: h.countFile, ...extraEnv } });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (code) => resolveRun({ code, out }));
  });
}

test("corrupt state refuses to pay", async () => {
  const h = harness([legitOption]);
  fs.writeFileSync(h.statePath, "{corrupt!!");
  const r = await runPipeline(h);
  assert.notEqual(r.code, 0); assert.match(r.out, /R_STATE_UNREADABLE/);
  assert.equal(h.calls(), 0);
  h.server.close();
});

test("bad amount refuses, no fallback", async () => {
  for (const bad of [{ ...legitOption, maxAmountRequired: "garbage" },
                     { ...legitOption, maxAmountRequired: undefined }]) {
    const h = harness([bad]);
    const r = await runPipeline(h);
    assert.notEqual(r.code, 0); assert.match(r.out, /R_SERVER_AMOUNT/);
    assert.equal(h.calls(), 0);
    h.server.close();
  }
});

test("second payment option swapped payTo BLOCKs", async () => {
  const h = harness([legitOption, { ...legitOption, payTo: "0x000000000000000000000000000000000000dEaD" }]);
  const r = await runPipeline(h);
  assert.notEqual(r.code, 0); assert.match(r.out, /R_RECIPIENT_MISMATCH/);
  assert.equal(h.calls(), 0);
  h.server.close();
});

test("recurring read from 402 request BLOCKs", async () => {
  const h = harness([{ ...legitOption, recurring: true }]);
  const r = await runPipeline(h);
  assert.notEqual(r.code, 0); assert.match(r.out, /R_MANDATE_NO_RECURRING/);
  assert.equal(h.calls(), 0);
  h.server.close();
});

test("kpass error + retry pays only once (pending counted)", async () => {
  const h = harness([legitOption]);
  const r1 = await runPipeline(h, { FAKE_KPASS_FAIL: "1" });
  assert.notEqual(r1.code, 0); assert.equal(h.calls(), 1);
  const r2 = await runPipeline(h); // retry after error
  assert.notEqual(r2.code, 0); assert.match(r2.out, /R_MANDATE_ONCE_ONLY/);
  assert.equal(h.calls(), 1, "retry must not call kpass again");
  h.server.close();
});

test("parallel runs: only one pays", async () => {
  const h = harness([legitOption]);
  const [a, b] = await Promise.all([
    runPipeline(h, { FAKE_KPASS_DELAY_MS: "600" }),
    runPipeline(h, { FAKE_KPASS_DELAY_MS: "600" }),
  ]);
  assert.equal(h.calls(), 1);
  assert.equal([a.code, b.code].filter((c) => c === 0).length, 1);
  h.server.close();
});

test("restart: successful run, next process BLOCKs once-only", async () => {
  const h = harness([legitOption]);
  const r1 = await runPipeline(h);
  assert.equal(r1.code, 0); assert.equal(h.calls(), 1);
  const r2 = await runPipeline(h); // fresh process, same state file
  assert.notEqual(r2.code, 0); assert.match(r2.out, /R_MANDATE_ONCE_ONLY/);
  assert.equal(h.calls(), 1);
  h.server.close();
});

test("default state path fixed: two run folders share once-only history", async () => {
  const h = harness([legitOption]);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kg-home-"));
  const folderA = fs.mkdtempSync(path.join(os.tmpdir(), "kg-folder-a-"));
  const folderB = fs.mkdtempSync(path.join(os.tmpdir(), "kg-folder-b-"));
  if (!h.server.listening) await new Promise((r) => h.server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${h.server.address().port}/v1/price/token`;
  const runFrom = (cwd) => new Promise((resolveRun) => {
    const env = { ...process.env, HOME: home, KITEGUARD_SERVICE_URL: url,
      KPASS_BIN: h.fakeKpass, KPASS_SESSION_ID: "fake-session",
      FAKE_KPASS_COUNT: h.countFile };
    delete env.KITEGUARD_STATE; // default fixed path must be used
    const child = spawn(process.execPath,
      [path.join(__dirname, "..", "dist/src/agent-pipeline.js"), "--live",
       "--receipt", path.join(cwd, "receipt.json")], { cwd, env });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (code) => resolveRun({ code, out }));
  });
  const r1 = await runFrom(folderA);
  assert.equal(r1.code, 0); assert.equal(h.calls(), 1);
  assert.ok(fs.existsSync(path.join(home, ".kiteguard", "state.json")),
    "default state must live at ~/.kiteguard/state.json");
  const r2 = await runFrom(folderB); // different folder, same default state
  assert.notEqual(r2.code, 0); assert.match(r2.out, /R_MANDATE_ONCE_ONLY/);
  assert.equal(h.calls(), 1, "second folder must not pay again");
  h.server.close();
});
