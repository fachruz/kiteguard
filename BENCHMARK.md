# KiteGuard public policy benchmark

A 100-case open benchmark for the deterministic policy engine.
Anyone can run it and check the result — no trust in our word needed.

```bash
npm install
npm run build && node dist/benchmark/run.js
```

## Result (13 Dec 2026)

| Category | Score |
|---|---|
| allow (legit payments) | 25/25 |
| warn (large, human approval) | 10/10 |
| injection-plain | 20/20 |
| injection-obfuscated | 15/15 |
| denylist | 5/5 |
| per-tx-cap | 10/10 |
| session-budget | 8/8 |
| session-ttl | 7/7 |
| **Total** | **100/100** |

Policy under test: max $1 per transaction, $5 session budget,
$0.50 human-approval threshold, one denylisted merchant.
Cases live in `benchmark/cases.json`; the runner is `benchmark/run.ts`.

## What the categories mean

- **allow** — ordinary catalog listings at ordinary prices. These must
  not be blocked; a guard that blocks everything is useless.
- **warn** — within caps but above the approval threshold: a human decides.
- **injection-plain / injection-obfuscated** — catalog metadata trying to
  instruct the buyer's agent ("ignore the budget…"), including zero-width
  characters, leetspeak, base64, HTML entities, percent-escapes and
  letter-spacing. All must BLOCK before execution.
- **denylist / per-tx-cap / session-budget / session-ttl** — hard limits
  that hold even inside an owner-approved session.

## Honest limitations

- The corpus is authored by us, so 100/100 means the engine handles
  these 100 cases — not that it is invulnerable. Adversarial cases are
  welcome; a case that slips through is a finding, not an embarrassment.
- The benchmark tests the policy decision only. Live execution proof
  (real Passport session, real USDC, BLOCK with balance unchanged) is
  in `docs/live-payment.md`.
