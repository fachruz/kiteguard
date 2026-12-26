# Correction — 26 Dec 2026 live mandate run

The original live log is unchanged:
`live-run/live-run-log-2026-12-26T04-45-31-128Z.json`

## Contradiction found (Claude review, 26 Dec 2026 11:47 WIB)

Inside that log, `mandate.note` says: "Dry-run: signer is a mock
counter, no payment." But the same log has `"mode": "live"`, an ALLOW
case with a real payment, HTTP 200, and tx
`0x4450f9f4a32877b272637a36cb69eaab0ca87ca753799a9a28cfbaa3abf0a258`,
and the Passport balance fell 0.167000 -> 0.166000 USDC.

## Which is true

The live facts are true; the note is wrong. The note was written for
the earlier dry-run (`run-mandate.mjs`, mock signer) and was copied
into the live log unchanged because `mandate-live.mjs` embedded the
mandate object verbatim. A payment of exactly 0.001 USDC did happen,
verified on-chain (see README, BaseScan link, block 75349795).

## Fix

`live-run/mandate-live.mjs` now sets the note by mode: live runs say
the ALLOW case pays via the owner-approved session and BLOCK/QUEUE
never call the signer; dry-runs keep the mock-signer note. The
original log was NOT edited; this file is the correction record.

## "Written before the run" — external proof

`mandate.json` carries `publishedAt` 2026-12-26T04:41:48Z (11:41 WIB)
and the live run started 04:45:31Z (11:45 WIB), but that timestamp
was produced by our own script. There is NO external proof for this
run: no GitHub commit containing the mandate was pushed before the
run (checked local repo folders; the mandate folder is local-only).
Claim honestly: mandate written before the run by our records, not
externally timestamped.

Next run, on Fachruz's gas: commit + push `mandate.json` to the
public repo BEFORE approving the session, then cite that commit hash
and its GitHub timestamp in the run log.
