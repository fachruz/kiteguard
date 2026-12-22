# KiteGuard mainnet trail — 22 December 2026

On 22 Dec 2026, five wallet-request decisions (all QUEUE) from the
builder's own PancakeSwap session were exported and sealed, and the
OpenServ head hash matched the local seal. That is the claim this
record supports — no more. The session's unlimited-approval BLOCK is
described below but is not inside the sealed chain. Everything below was observed live on 22 Dec 2026 (WIB,
UTC+7). Limits are stated as plainly as the results.

Try it yourself: https://fachruz.github.io/kiteguard/ — the checker on
that page runs the exact policy code the extension runs
(`docs/policy.js` and `extension/policy.js` are byte-identical,
policy v1.0.1 at the time of this trail; the current policy is
v1.0.4, SHA-256
`442284f42e44708e5c9705713441e016d2ff93b1f81132dd722eb97d479f26b9`).

## Chronology

### 1. The extension guards a real DEX session (PancakeSwap, Base mainnet)

On PancakeSwap (https://pancake.xyz, Base), the KiteGuard extension
intercepted wallet requests before MetaMask:

- **BLOCK — unlimited approval.** PancakeSwap requested an unlimited
  token approval to spender
  `0x2f68417a18da681589f4ea64b9cc9839209acff7`. KiteGuard blocked it
  (rule `R_UNLIMITED_APPROVAL`, policy v1.0.1) and did not forward it
  to the wallet. The only button was "Close — do not forward".
- **Two-step override (extension v1.0.2).** Because a legitimate DEX
  sometimes asks for an unlimited approval, continuing past a BLOCK is
  a deliberate two-step override: a small "I understand the risk" link,
  then a second warning naming the exact spender, what an unlimited
  approval can drain, and the safer limited-approval path — only then
  "Continue anyway", which forwards the original request unchanged to
  MetaMask, the final signer. The override is recorded as a receipt.
  The verdict itself stays BLOCK; the human decides, on the record.
- **QUEUE — owner review.** Requests the policy cannot auto-allow
  (connect, chain switch, watch-asset, contract call) paused in a
  QUEUE popup first; the owner clicked Continue, and only then did
  MetaMask see them.

### 2. Receipts recorded locally, exported at the user's request (v1.0.3)

Extension v1.0.3 records every BLOCK, override, and QUEUE decision as
a receipt in `chrome.storage.local` (the manifest's only permission is
`storage`). Nothing is sent anywhere in the background. Sealing to
OpenServ happens only at the user's request — that is a deliberate
design decision: a guard that silently reports would deserve the
suspicion it gets.

On 22 Dec 2026 the owner opened the receipt history, clicked
**Seal to OpenServ**, and exported the seal package
(prepared 2026-12-22T04:50:26.077Z). Five receipts, all QUEUE
continue, policy v1.0.1, origin https://pancake.xyz:

| Time (UTC) | Method | Rule | Spender |
|---|---|---|---|
| 2026-12-22T04:39:11.511Z | `metamask_getProviderState` | `R_UNKNOWN_METHOD` | — |
| 2026-12-22T04:39:28.767Z | `eth_requestAccounts` | `R_CONNECT_REVIEW` | — |
| 2026-12-22T04:39:34.785Z | `wallet_switchEthereumChain` | `R_WALLET_SETTING_REVIEW` | — |
| 2026-12-22T04:40:25.024Z | `wallet_watchAsset` | `R_WALLET_SETTING_REVIEW` | — |
| 2026-12-22T04:44:33.030Z | `eth_sendTransaction` | `R_CONTRACT_CALL_REVIEW` | `0x2f68417a18da681589f4ea64b9cc9839209acff7` |

### 3. Canonical seal — one format everywhere

The receipts were sealed into a SHA-256 hash chain
(`src/audit-graph.ts`: chronological order,
`sha256("kiteguard-audit-v1\n" + prevHash + "\n" + canonicalJson)`,
genesis 64 zeros). Head hash:

```
ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b
```

Re-verification: 5/5 nodes. Anyone holding the package can recompute
the chain and must arrive at the same head; editing or deleting a
single receipt breaks it. (The seal canonicalizes chronological
order, so the order of receipts inside a package is not itself
proof; editing a timestamp changes the head. Reproduce it:
`node graphs/audit-v2-seal.cjs graphs/pancakeswap-receipts-22dec2026.json ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b`
— the expected head must be supplied from outside the package.)

### 4. Sealed and verified on OpenServ — audit graph v2, INTACT, $0.00

The original audit graph (`gr_6380f03e885a249e`, first INTACT run
13 Dec 2026) could not finish this seal: its DECISION node
(`integrity_verdict`) kept failing with
"System One request failed (HTTP 402)" from the platform side, even
though the workspace credit was proven present ($10.83 in Billing).
The node's type cannot be changed to SCRIPT through the console UI.

So the seal moved to a new graph where code alone decides:

- **Graph:** "KiteGuard Audit Graph v2 — deterministic receipt seal"
  (`gr_206a5109c0b617fb`), every node a SCRIPT, no paid decision
  service in the path.
- **Run:** `948ae3e8-4b6d-491a-81cc-fd95395c7efb`, status COMPLETED.
- **Input:** the same 5 QUEUE receipts from the extension export.
- **Verdict:** **INTACT** (`no_integrity_violation`).
- **Head hash:** `ceda04beb503b5d073f4858a2bbf8d69aa49cccb262e6fdbec23ff217ee1446b`
  — identical to the canonical local seal.
- **Run cost:** $0.00.

The old graph was not deleted. It remains the first audit graph, with
its DECISION node blocked by the platform 402.

## The chain, in one line

Five QUEUE decisions from the builder's own PancakeSwap session →
exported at the user's request → sealed into a hash chain → OpenServ
audit graph v2 returned INTACT with the same head hash, for $0.00.
The BLOCK and override path were observed in the same session but
their receipts are not part of this sealed package.

The model proposes and explains; deterministic code decides whether
money may move — and now deterministic code also seals the proof.

## Honest limits

- **The BLOCK is not in the sealed chain.** All five sealed receipts
  are QUEUE with `override: false`. The unlimited-approval BLOCK rests
  on the builder's account and screenshots, not on the seal.
- **Receipts are unsigned local records.** They live in editable
  `chrome.storage.local`, were sealed after the fact, and carry no
  signature, chain ID, calldata, value, or transaction hash. The seal
  proves this package hashes to the published head and later edits are
  detectable; it does not prove the receipts are authentic or tie them
  to Base or to any transaction. INTACT on a first-time seal says
  little about what happened before sealing.
- **No verified landed transaction hash from this PancakeSwap
  session.** The receipts prove the guard's decisions (BLOCK, override
  path, QUEUE continues) and the contract-call request reaching the
  wallet. They do not by themselves prove a swap landed on-chain, and
  this record does not claim one. QUEUE → Continue → landed on-chain
  with a verifiable hash remains the next proof to capture.
- **One user so far: the builder.** No independent person has run the
  extension yet. A second user, with their own wallet, is the other
  next proof.
- **Manual install.** The extension installs via Developer mode /
  Load unpacked; it is not in the Chrome Web Store yet.
- **Sealing is export-and-run, not one click.** The extension exports
  a seal-ready package at the user's request; direct delivery from the
  extension to the audit graph is not connected yet. Nothing is sent
  in the background, by design.
- **The extension cannot auto-ALLOW a transfer or swap today.**
  Without a USD value it QUEUEs for the owner. That is the safe
  default, stated openly.
- The earlier $40 BLOCK in KiteGuard material was an injection test
  request, not a real payment saved; it is not part of this trail.
