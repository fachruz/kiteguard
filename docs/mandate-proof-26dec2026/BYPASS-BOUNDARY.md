# Bypass boundary — honest limits

KiteGuard guards only the path that goes through it.

## Guarded path
Agent proposes invoice -> mandate layer + deterministic policy decide
ALLOW/QUEUE/BLOCK -> only ALLOW reaches the signer/session executor.
BLOCK and QUEUE never call the signer (proven by mock signer call
counts in run-log.json; live session executor is Kite Passport/kpass
under an owner-approved, capped session).

## Not guarded
- If the agent holds a raw private key, it can sign and pay without
  ever asking KiteGuard. The guard is then decoration.
- If the agent has any second payment path (another wallet, an
  exchange API key, a pre-approved unlimited allowance), payments on
  that path are invisible to KiteGuard.
- A malicious page/process in the same JS realm as the browser
  extension wrapper can bypass that wrapper (established 22 Dec 2026);
  real protection there needs wallet/account-level enforcement.
- Invoice fields the guard does not receive cannot be checked.
  Missing payTo/asset/network BLOCK (fail closed) for allowlisted
  merchants. The agent pipeline reads the server's HTTP 402 payment
  request and evaluates every payment option in it; unreadable
  request, missing/garbage amount (no fallback to our constant), or
  unreadable recurring field all fail closed. A corrupt/unreadable
  purchase-state file also refuses payment instead of resetting
  once-only history. Live runs hold a state lock (a parallel run
  refuses) and record a pending purchase before calling kpass, so an
  error/timeout after paying cannot be retried into a second payment;
  clearing a pending/failed record is a human decision. The default
  state path is fixed (`~/.kiteguard/state.json`, `$KITEGUARD_STATE`
  overrides), so the run folder no longer changes the history;
  once-only still holds only within the same state file. A stale lock
  after a crash must be removed by hand. Tested with a fake server and
  fake kpass in test/pipeline-fake.test.cjs; no money moved.
  BUT kpass itself pays by URL: nothing cryptographically binds the
  evaluated 402 request to the payment kpass then makes. A server that
  changes terms between the two calls is not caught by this version.
  That binding is NOT closed; do not claim it is.
- Pattern-based injection screening misses paraphrases (see BREAK-IT.md).

## Design rule that follows
The agent must never hold an unrestricted key. It holds a capped,
expiring, owner-approved session (Kite Passport). Nothing enforces
that every session payment passes the mandate check: kpass can be
called directly, bypassing KiteGuard entirely. The mandate check
protects only payments routed through the pipeline. Remove the capped
session and the protection claim collapses.
