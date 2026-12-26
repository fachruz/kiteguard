# KiteGuard mandate proof — 26 Dec 2026

One run, one mandate. Dry-run first (mock signer), then one live run
26 Dec 2026 11:45 WIB with an owner-passkey-approved Kite Passport
session: legit invoice ALLOW and paid 0.001 USDC, recurring BLOCK,
unknown merchant QUEUE, second purchase BLOCK. The OpenServ console
graphs did not decide these payments and are not called from code
yet; do not claim otherwise.

## Live tx verified on-chain (Base RPC, read-only)

- Tx: https://basescan.org/tx/0x4450f9f4a32877b272637a36cb69eaab0ca87ca753799a9a28cfbaa3abf0a258
- Status success (0x1), block 75349795.
- USDC contract `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`;
  Transfer log: from Passport `0x2e3c81AD41BAF416ADde490a1a06D7D9a7297567`
  to `0x127462e296fac1a7f5cf33ba57bb2f0fff5cd0b6`, amount 1000 raw
  units = 0.001 USDC. Tx sender is a relayer
  (`0x8f5cb67b49555e614892b7233cfddebfb746e531`), as expected for x402.
- Passport balance 0.167000 -> 0.166000 USDC: exactly the ALLOW case.

See CORRECTION.md: the live log's mandate note wrongly says
"Dry-run... no payment" (copied from the dry-run); the log is
unchanged and the correction is recorded separately. The mandate's
"written before the run" timestamp is from our own script; there is
no external (GitHub) proof for this run.

## Repeat it (clean clone, no wallet)

From the repo root:

    npm run build
    node docs/mandate-proof-26dec2026/run-mandate.mjs   # ALLOW -> BLOCK -> QUEUE -> BLOCK, one uncut run
    node docs/mandate-proof-26dec2026/shadow.mjs        # shadow/pantau: verdicts only, blocks/signs nothing
    node docs/mandate-proof-26dec2026/break-it.mjs --examples
    node docs/mandate-proof-26dec2026/break-it.mjs '{"serviceId":"anchor-x402","amountUsd":0.001,"recurring":true}'
    node docs/mandate-proof-26dec2026/mandate-test.mjs  # original 4 independent cases
    node scripts/shadow.mjs                              # same engine, labelled shadow set
    node scripts/shadow.mjs invoices.example.jsonl --config mandate.config.example.json  # builder invoices
    npm test

All mandate logic is the repo engine `src/policy.ts`
`evaluateMandate` (built to `dist/`); `mandate-engine.mjs` in this
folder is wiring only (loads `mandate.json`, binds anchor-x402 to its
payTo/asset/network), not a second copy of the logic.

## What is proven (26 Dec 2026, this folder)

- `mandate.json` was written and timestamped (2026-12-26T04:41:48Z)
  before the run (04:42:06Z): buy one price lookup, once only, max
  $0.01, anchor-x402 only, no recurring, unknown merchant QUEUE.
- One sequential run, one state, uncut log (`run-log.json`/`run-log.txt`):
  legit $0.001 ALLOW (signer called once), recurring invoice BLOCK
  (signer 0), unknown merchant QUEUE (signer 0, owner rejection
  simulated and recorded), second purchase BLOCK once-only (signer 0).
- Shadow mode records verdicts and blocks nothing, protects nothing.
  Built-in labelled set now 14 cases: 13/14 correct, false-blocks 0,
  false-allows 1 (injection paraphrase). Labels are ours; not
  external validation, not real-world accuracy. It also accepts a
  builder invoice file (offline analysis of exported invoices; log
  rows carry the full invoice, malformed lines are logged as errors
  and the run continues, purchase limit applies per UTC day by
  default so a shadow week fits); see root README.
- Break-it mode needs no wallet. First attack run leaked 5/12; four
  leaks were fixed same day, one remains open:
  injection paraphrase reaches ALLOW. See `BREAK-IT.md`.
- Balance evidence read-only (`balance-evidence.json`), DRY-RUN only:
  Passport $0.167 USDC on Base before and after the dry run, unchanged
  (mock signer, no payment). The LIVE run balance is the
  0.167000 -> 0.166000 line above. Transfer history was NOT fully
  verified (public RPC log chunks failed); the only on-chain claim is
  the single checked transaction above.
- Bypass boundary written down in `BYPASS-BOUNDARY.md`: an agent
  holding a raw private key or a second payment path bypasses the
  guard entirely.

## What is NOT proven yet

- The live run on 26 Dec used a local mandate layer that was not yet
  in the repo engine; it has since been merged into `src/policy.ts`
  (`evaluateMandate`, incl. recipient binding) and the scripts above
  now run that same engine code. The live log itself is unchanged.
- The three held invoices in the live run are constructed test
  examples, not real attacks. `signerCalled: false` is our own code's
  record, not independent proof; external corroboration is only the
  balance delta (exactly 0.001) and the one transaction checked
  on-chain above. No complete transfer-history claim is made.
- No external user. Shadow mode has never run beside another builder's
  agent; the one-week offer is drafted in `TAWARAN-BUILDER.md`, unsent.
- Injection screening is pattern-based and misses paraphrases.

## Arti singkat (Indonesia)

Satu run live 26 Des 11:45 WIB: sah ALLOW bayar 0,001 USDC (tx
terverifikasi on-chain, blok 75349795), langganan BLOCK, merchant
baru QUEUE, pembelian kedua BLOCK. Saldo 0,167 -> 0,166, selisih
tepat pembayaran ALLOW. Catatan dry-run di log live salah salin;
koreksinya di CORRECTION.md, log asli tidak diubah. Timestamp mandat
dari skrip sendiri, belum ada bukti luar GitHub. Mode pantau
mencatat verdik tanpa memblokir/menandatangani: 11/12 benar, salah
blokir 0, salah lolos 1. Yang belum: belum ada pengguna luar;
lapisan mandat kini masuk engine repo.
