# KiteGuard mainnet trail — 22 December 2026

This is the permanent record of the day KiteGuard's proof chain closed
end to end on a real site, with a real wallet, and was sealed on
OpenServ. Everything below was observed live on 22 Dec 2026 (WIB,
UTC+7). Limits are stated as plainly as the results.

Try it yourself: https://fachruz.github.io/kiteguard/ — the checker on
that page runs the exact policy code the extension runs
(`docs/policy.js` and `extension/policy.js` are byte-identical,
policy v1.0.1, SHA-256
`f5046335d51f3ddf9fbf52dab6efa14e7ab34d613af918b050bca048d1462468`).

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
the chain and must arrive at the same head; editing, deleting, or
reordering a single receipt breaks it.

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

Extension guards the wallet on a real DEX → BLOCK stops the unlimited
approval, QUEUE pauses the rest for the owner → receipts recorded
locally → exported only at the user's request → sealed into a hash
chain → verified INTACT on OpenServ with the same head hash, for $0.00.

The model proposes and explains; deterministic code decides whether
money may move — and now deterministic code also seals the proof.

## Honest limits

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
