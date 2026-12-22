/* KiteGuard shared policy engine — ONE source of truth.
 * This exact file ships in two places, byte-identical:
 *   extension/policy.js  (loaded by the browser extension before injected.js)
 *   docs/policy.js       (loaded by the public try-it page)
 * test/policy-bypass.test.cjs and scripts/check-policy-parity.sh fail
 * if the copies differ.
 * Deterministic rules decide; a model only explains.
 *
 * evaluate(method, params, origin, opts)
 *   method/params: a real EIP-1193 request, exactly as a website sends it.
 *   opts.amountUsd / opts.capUsd: optional USD value + per-transaction cap.
 *     The try-it page supplies both (typed by the visitor). The extension
 *     does not know a transaction's USD value yet, so it passes neither and
 *     transfers therefore QUEUE for the owner instead of auto-ALLOW.
 * Returns { verdict: "allow"|"queue"|"block", rule, title, reason, lines,
 *           policyVersion, forwarded }.
 * forwarded: "wallet" (ALLOW), "owner" (QUEUE: waits), "prevented" (BLOCK).
 *
 * v1.0.5 (22 Dec 2026): legacy increaseApproval (0xd73dd623),
 * on-chain DAI permit (0x8fcbaf0c, allowed=true = unlimited), and
 * multicall(bytes[]) / multicall(uint256,bytes[]) wrapping a blocked
 * call now BLOCK (external review round 5). BLOCK still covers only
 * the specific direct approval/permit formats decoded here; other
 * contract calls QUEUE. Built-ins used for lookups are captured bound
 * at load, so a page replacing Function.prototype.call afterwards
 * cannot flip the read-only check. That is a cheap fix, not hostile-
 * page proof: a malicious page sharing this realm can still bypass
 * a MAIN-world wrapper (see README honest limits).
 * v1.0.4 (22 Dec 2026): READ_ONLY/GUARDED are null-prototype maps
 * and lookups use a captured hasOwnProperty, so polluting
 * Object.prototype (Object.prototype.eth_sendTransaction = 1) cannot
 * make a guarded method count as read-only (external review round 4).
 * v1.0.3 (22 Dec 2026): the exported api, READ_ONLY and GUARDED are
 * frozen and the global binding is non-writable/non-configurable.
 * injected.js also captures evaluate + a private read-only copy.
 * v1.0.2 (22 Dec 2026): read-only provider-state methods
 * (metamask_getProviderState, wallet_getCallsStatus) join the explicit
 * read-only allowlist instead of QUEUEing for owner review.
 * v1.0.1 (22 Dec 2026): closes five bypasses found in external review —
 * Permit2 max uint160 allowance nested in details, DAI-style permit with
 * allowed:true, increaseAllowance with a max value, unlimited approval
 * inside wallet_sendCalls, and eth_signTransaction falling through to
 * read-only ALLOW. Unknown methods now QUEUE; only an explicit read-only
 * allowlist auto-allows.
 */
(function (global) {
  "use strict";
  var POLICY_VERSION = "1.0.5";
  var UNLIMITED = (1n << 200n);
  var UINT160_MAX = (1n << 160n) - 1n;
  /* Captured bound at load (round 5): replacing
   * Function.prototype.call later cannot reach these. */
  var fnCall = Function.prototype.call;
  var hasOwnBound = fnCall.bind(Object.prototype.hasOwnProperty);
  var objectKeys = Object.keys;
  var arrayForEach = fnCall.bind(Array.prototype.forEach);
  function hasOwn(obj, key) { return hasOwnBound(obj, key); }
  function nullMap(obj) {
    var m = Object.create(null);
    arrayForEach(objectKeys(obj), function (k) { m[k] = obj[k]; });
    return m;
  }
  var READ_ONLY = nullMap({
    eth_accounts: 1, eth_blockNumber: 1, eth_call: 1, eth_chainId: 1,
    eth_coinbase: 1, eth_createAccessList: 1, eth_estimateGas: 1,
    eth_feeHistory: 1, eth_gasPrice: 1, eth_getBalance: 1,
    eth_getBlockByHash: 1, eth_getBlockByNumber: 1,
    eth_getBlockReceipts: 1, eth_getBlockTransactionCountByHash: 1,
    eth_getBlockTransactionCountByNumber: 1, eth_getCode: 1,
    eth_getFilterChanges: 1, eth_getFilterLogs: 1, eth_getLogs: 1,
    eth_getProof: 1, eth_getStorageAt: 1, eth_getTransactionByBlockHashAndIndex: 1,
    eth_getTransactionByBlockNumberAndIndex: 1, eth_getTransactionByHash: 1,
    eth_getTransactionCount: 1, eth_getTransactionReceipt: 1,
    eth_getUncleByBlockHashAndIndex: 1, eth_getUncleByBlockNumberAndIndex: 1,
    eth_getUncleCountByBlockHash: 1, eth_getUncleCountByBlockNumber: 1,
    eth_maxPriorityFeePerGas: 1, eth_newBlockFilter: 1, eth_newFilter: 1,
    eth_newPendingTransactionFilter: 1, eth_protocolVersion: 1,
    eth_simulateV1: 1, eth_syncing: 1, eth_uninstallFilter: 1,
    net_listening: 1, net_peerCount: 1, net_version: 1,
    wallet_getCapabilities: 1, wallet_getPermissions: 1,
    wallet_getCallsStatus: 1, metamask_getProviderState: 1,
    web3_clientVersion: 1, web3_sha3: 1
  });
  var GUARDED = nullMap({
    eth_sendTransaction: 1, eth_sign: 1, eth_signTransaction: 1,
    personal_sign: 1, eth_signTypedData: 1, eth_signTypedData_v3: 1,
    eth_signTypedData_v4: 1, wallet_sendCalls: 1,
    eth_requestAccounts: 1, wallet_requestPermissions: 1,
    wallet_switchEthereumChain: 1, wallet_addEthereumChain: 1,
    wallet_watchAsset: 1, wallet_sendTransaction: 1
  });

  function shortAddr(a) {
    a = String(a || "");
    return a.length > 14 ? a.slice(0, 8) + "…" + a.slice(-6) : a;
  }
  function word(data, i) {
    var hex = String(data || "").replace(/^0x/, "");
    var w = hex.slice(8 + i * 64, 8 + (i + 1) * 64);
    if (!w) return 0n;
    try { return BigInt("0x" + w); } catch (e) { return 0n; }
  }
  function addrWord(data, i) {
    var hex = String(data || "").replace(/^0x/, "");
    var w = hex.slice(8 + i * 64, 8 + (i + 1) * 64);
    return w ? "0x" + w.slice(-40) : "";
  }
  function weiToNative(v) {
    try {
      var wei = BigInt(v || "0x0");
      var whole = wei / (10n ** 18n);
      var frac = (wei % (10n ** 18n)).toString().padStart(18, "0").slice(0, 6).replace(/0+$/, "");
      return whole.toString() + (frac ? "." + frac : "");
    } catch (e) { return "?"; }
  }
  function hexToText(h) {
    try {
      var hex = String(h || "").replace(/^0x/, "");
      if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2) return String(h || "");
      var bytes = new Uint8Array(hex.length / 2);
      for (var i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
      return new TextDecoder().decode(bytes);
    } catch (e) { return String(h || ""); }
  }
  function out(verdict, rule, reason, lines) {
    return {
      verdict: verdict, rule: rule,
      title: verdict === "block" ? "BLOCK — Stop"
           : verdict === "queue" ? "QUEUE — Wait for you" : "ALLOW",
      reason: reason, lines: lines, policyVersion: POLICY_VERSION,
      forwarded: verdict === "allow" ? "wallet"
               : verdict === "queue" ? "owner" : "prevented"
    };
  }
  function isUnlimitedAmount(n) { return n >= UNLIMITED || n >= UINT160_MAX; }

  /* Decode multicall(bytes[]) / multicall(uint256,bytes[]) inner
   * calls (ABI bytes[] tail). Returns array of inner calldata hex
   * strings, or null if undecodable. Bounded: max 32 calls. */
  function decodeMulticall(data, withDeadline) {
    try {
      var hex = String(data || "").replace(/^0x/, "");
      var wordAt = function (byteOff) {
        var w = hex.slice(byteOff * 2, byteOff * 2 + 64);
        return w.length === 64 ? BigInt("0x" + w) : null;
      };
      var headWords = withDeadline ? 2 : 1;
      var arrOff = wordAt(4 + (headWords - 1) * 32);
      if (arrOff === null || arrOff > 100000n) return null;
      var base = 4 + Number(arrOff);
      var len = wordAt(base);
      if (len === null || len > 32n) return null;
      var calls = [];
      for (var i = 0; i < Number(len); i++) {
        var rel = wordAt(base + 32 + i * 32);
        if (rel === null || rel > 1000000n) return null;
        var itemBase = base + 32 + Number(rel);
        var itemLen = wordAt(itemBase);
        if (itemLen === null || itemLen > 100000n) return null;
        var start = (itemBase + 32) * 2;
        var inner = hex.slice(start, start + Number(itemLen) * 2);
        if (inner.length !== Number(itemLen) * 2) return null;
        calls.push("0x" + inner);
      }
      return calls;
    } catch (e) { return null; }
  }

  function evaluate(method, params, origin, opts) {
    params = Array.isArray(params) ? params : [];
    opts = opts || {};
    var cap = (opts.capUsd != null && opts.capUsd > 0) ? Number(opts.capUsd) : null;
    var amt = (opts.amountUsd != null && opts.amountUsd >= 0) ? Number(opts.amountUsd) : null;
    var lines = ["Site: " + (origin || ""), "Method: " + method];
    if (amt != null) lines.push("USD value (policy input): $" + amt + (cap != null ? " (cap $" + cap + ")" : ""));

    if (hasOwn(READ_ONLY, method)) return out("allow", "R_READ_ONLY", "", lines);

    if (method === "eth_sign") {
      return out("block", "R_HASH_SIGN",
        "eth_sign asks for a signature over an unreadable hash. You cannot see what you would be approving, so KiteGuard does not forward it to the wallet.", lines);
    }
    if (method === "eth_signTransaction") {
      return out("block", "R_SIGN_TRANSACTION",
        "eth_signTransaction asks the wallet to sign a transaction outside the normal send flow. Signing is not read-only, so KiteGuard does not forward it.", lines);
    }
    if (method === "eth_requestAccounts" || method === "wallet_requestPermissions") {
      return out("queue", "R_CONNECT_REVIEW",
        "This site asks to connect to your wallet. Continue only if you started this yourself.", lines);
    }
    if (method === "wallet_switchEthereumChain" || method === "wallet_addEthereumChain" ||
        method === "wallet_watchAsset") {
      return out("queue", "R_WALLET_SETTING_REVIEW",
        "This site asks to change a wallet setting (network or watched asset). Continue only if you expected this.", lines);
    }

    if (method === "wallet_sendCalls") {
      var batch = params[0] || {};
      var calls = Array.isArray(batch.calls) ? batch.calls
                : (Array.isArray(params[0]) ? params[0] : []);
      lines.push("Batch: " + calls.length + " call(s), decoded one by one");
      var worst = null;
      for (var i = 0; i < calls.length; i++) {
        var sub = evaluate("eth_sendTransaction", [calls[i] || {}], origin, opts);
        lines.push("Call " + (i + 1) + ": " + sub.verdict.toUpperCase() + " by " + sub.rule);
        if (sub.verdict === "block") {
          return out("block", sub.rule,
            "Call " + (i + 1) + " of this batch is blocked: " + sub.reason, lines);
        }
        if (sub.verdict === "queue") worst = sub;
      }
      return out("queue", "R_BATCH_REVIEW",
        "This site asks for a batch of transactions (wallet_sendCalls)" +
        (calls.length ? "" : " with no decodable calls") +
        ". Continue only if you started this yourself.", lines);
    }

    if (method === "eth_sendTransaction" || method === "wallet_sendTransaction") {
      var tx = params[0] || {};
      var data = String(tx.data || tx.input || "0x");
      var sel = data.slice(0, 10).toLowerCase();
      lines.push("Destination: " + shortAddr(tx.to || "(new contract)"));
      lines.push("Native value: " + weiToNative(tx.value) + " (active network unit)");

      if (sel === "0x095ea7b3" || sel === "0x39509351" || sel === "0xd73dd623") {
        var spender = addrWord(data, 0), amount = word(data, 1);
        var kind = sel === "0x095ea7b3" ? "token approval" : sel === "0xd73dd623" ? "increaseApproval" : "increaseAllowance";
        lines.push("Type: " + kind + " to " + shortAddr(spender));
        if (isUnlimitedAmount(amount)) {
          return out("block", "R_UNLIMITED_APPROVAL",
            "An approval with no amount limit to " + shortAddr(spender) + ". Once approved, that party could take your tokens at any time. Not forwarded to the wallet.", lines);
        }
        if (cap != null && amt != null && amt > cap) {
          return out("block", "R_PER_TX_CAP",
            "Approval of $" + amt + " exceeds your per-transaction cap of $" + cap + ". Not forwarded to the wallet.", lines);
        }
        return out("queue", "R_APPROVAL_REVIEW",
          "A limited " + kind + " to " + shortAddr(spender) + ". Check this is really the DEX/contract you meant, then continue.", lines);
      }
      if (sel === "0xa457c2d7") {
        lines.push("Type: decreaseAllowance to " + shortAddr(addrWord(data, 0)));
        return out("queue", "R_REVOKE_REVIEW",
          "Reducing an existing approval (decreaseAllowance). This moves in the safe direction.", lines);
      }
      if (sel === "0x87517c45") {
        var p2spender = addrWord(data, 1), p2amount = word(data, 2);
        lines.push("Type: Permit2 approval to " + shortAddr(p2spender));
        if (isUnlimitedAmount(p2amount)) {
          return out("block", "R_UNLIMITED_APPROVAL",
            "A Permit2 approval at the maximum uint160 amount to " + shortAddr(p2spender) + " — effectively no limit. Not forwarded to the wallet.", lines);
        }
        return out("queue", "R_APPROVAL_REVIEW",
          "A limited Permit2 approval to " + shortAddr(p2spender) + ". Check this is really the contract you meant, then continue.", lines);
      }
      if (sel === "0xd505accf") {
        var permitSpender = addrWord(data, 1), permitValue = word(data, 2);
        lines.push("Type: on-chain permit to " + shortAddr(permitSpender));
        if (isUnlimitedAmount(permitValue)) {
          return out("block", "R_UNLIMITED_PERMIT",
            "An on-chain permit with no amount limit to " + shortAddr(permitSpender) + ". Not forwarded to the wallet.", lines);
        }
        return out("queue", "R_PERMIT_REVIEW",
          "A limited on-chain permit to " + shortAddr(permitSpender) + ". Continue only if you started this yourself.", lines);
      }
      if (sel === "0x8fcbaf0c") {
        var daiSpender = addrWord(data, 1), daiAllowed = word(data, 4) !== 0n;
        lines.push("Type: DAI-style on-chain permit to " + shortAddr(daiSpender));
        if (daiAllowed) {
          return out("block", "R_UNLIMITED_PERMIT",
            "A DAI-style permit with allowed=true to " + shortAddr(daiSpender) + " — that grants an unlimited allowance. Not forwarded to the wallet.", lines);
        }
        return out("queue", "R_PERMIT_REVIEW",
          "A DAI-style permit with allowed=false to " + shortAddr(daiSpender) + " (grants nothing). Continue only if you started this yourself.", lines);
      }
      if (sel === "0xac9650d8" || sel === "0x5ae401dc") {
        var innerCalls = decodeMulticall(data, sel === "0x5ae401dc");
        var depth = (opts && opts._depth) || 0;
        if (innerCalls && depth < 3) {
          lines.push("Type: multicall, " + innerCalls.length + " inner call(s) decoded");
          for (var ci = 0; ci < innerCalls.length; ci++) {
            var subOpts = { amountUsd: opts.amountUsd, capUsd: opts.capUsd, _depth: depth + 1 };
            var sub = evaluate("eth_sendTransaction",
              [{ to: tx.to, value: "0x0", data: innerCalls[ci] }], origin, subOpts);
            lines.push("Inner call " + (ci + 1) + ": " + sub.verdict.toUpperCase() + " by " + sub.rule);
            if (sub.verdict === "block") {
              return out("block", sub.rule,
                "Inner call " + (ci + 1) + " of this multicall is blocked: " + sub.reason, lines);
            }
          }
          return out("queue", "R_MULTICALL_REVIEW",
            "A multicall bundling " + innerCalls.length + " call(s); none matched a blocking rule. Continue only if you started this yourself.", lines);
        }
        lines.push("Type: multicall (inner calls not decodable here)");
        return out("queue", "R_MULTICALL_REVIEW",
          "A multicall whose inner calls KiteGuard could not decode. Continue only if you started this yourself.", lines);
      }
      if (sel === "0xa22cb465") {
        var op = addrWord(data, 0), approved = word(data, 1) !== 0n;
        lines.push("Type: setApprovalForAll to " + shortAddr(op));
        if (approved) {
          return out("block", "R_SET_APPROVAL_FOR_ALL",
            "setApprovalForAll gives " + shortAddr(op) + " control over ALL NFTs/tokens in this collection. Not forwarded to the wallet.", lines);
        }
        return out("queue", "R_REVOKE_REVIEW",
          "Revoking a blanket approval (setApprovalForAll = false) for " + shortAddr(op) + ". This moves in the safe direction.", lines);
      }
      if (sel === "0xa9059cbb" || sel === "0x23b872dd") {
        var rawAmount = sel === "0xa9059cbb" ? word(data, 1) : word(data, 2);
        lines.push("Type: token transfer, raw amount " + rawAmount.toString() + " (smallest token unit)");
        if (cap != null && amt != null && amt > cap) {
          return out("block", "R_PER_TX_CAP",
            "Transfer of $" + amt + " exceeds your per-transaction cap of $" + cap + ". Not forwarded to the wallet.", lines);
        }
        if (cap != null && amt != null) {
          return out("allow", "R_WITHIN_CAP",
            "Transfer of $" + amt + " is within your $" + cap + " cap and hits no blocking rule.", lines);
        }
        return out("queue", "R_TRANSFER_REVIEW",
          "A token transfer out of your wallet. Check the destination and amount in the wallet popup after this.", lines);
      }
      if (data.length > 2) {
        lines.push("Type: contract call (" + sel + ")");
        return out("queue", "R_CONTRACT_CALL_REVIEW",
          "A transaction from this site. If this is the swap/transfer you just clicked, continue to the wallet.", lines);
      }
      if (cap != null && amt != null && amt > cap) {
        return out("block", "R_PER_TX_CAP",
          "Transfer of $" + amt + " exceeds your per-transaction cap of $" + cap + ". Not forwarded to the wallet.", lines);
      }
      if (cap != null && amt != null) {
        return out("allow", "R_WITHIN_CAP",
          "Transfer of $" + amt + " is within your $" + cap + " cap and hits no blocking rule.", lines);
      }
      return out("queue", "R_TRANSFER_REVIEW",
        "A transaction from this site. If this is the transfer you just clicked, continue to the wallet.", lines);
    }

    if (method === "personal_sign") {
      var msg = hexToText(params[0]);
      lines.push("Message: " + (msg.length > 220 ? msg.slice(0, 220) + "…" : msg));
      return out("queue", "R_SIGN_REVIEW",
        "This site asks for a message signature. Read the message above — do not continue if it mentions approve/permit/transfer in a way you do not recognise.", lines);
    }

    if (method.indexOf("eth_signTypedData") === 0) {
      var raw = params[1];
      var text = typeof raw === "string" ? raw : JSON.stringify(raw || {});
      var unlimited = false, daiAllowed = false, spender2 = "";
      try {
        var parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        var m = (parsed && parsed.message) || {};
        spender2 = m.spender || "";
        (function walk(node) {
          if (!node || typeof node !== "object") return;
          if (Array.isArray(node)) { node.forEach(walk); return; }
          arrayForEach(objectKeys(node), function (k) {
            var v = node[k];
            if (k === "allowed" && v === true) daiAllowed = true;
            if ((k === "amount" || k === "value" || k === "allowance") &&
                (typeof v === "string" || typeof v === "number")) {
              try { if (isUnlimitedAmount(BigInt(String(v)))) unlimited = true; }
              catch (e) { /* non-numeric amount field: ignore */ }
            }
            if (k === "spender" && typeof v === "string" && !spender2) spender2 = v;
            walk(v);
          });
        })(m);
      } catch (e) { /* unparseable typed data still QUEUEs below */ }
      if (daiAllowed) {
        return out("block", "R_UNLIMITED_PERMIT",
          "A DAI-style permit with allowed: true" + (spender2 ? " for " + shortAddr(spender2) : "") + " — that is an unlimited allowance in disguise. Not forwarded to the wallet.", lines);
      }
      if (unlimited) {
        return out("block", "R_UNLIMITED_PERMIT",
          "A signed permit with no amount limit" + (spender2 ? " to " + shortAddr(spender2) : "") + " (including Permit2-style nested allowances). This can move tokens without an on-chain approval transaction. Not forwarded to the wallet.", lines);
      }
      if (cap != null && amt != null && amt > cap) {
        return out("block", "R_PER_TX_CAP",
          "Permit of $" + amt + " exceeds your per-transaction cap of $" + cap + ". Not forwarded to the wallet.", lines);
      }
      lines.push("Data: " + (text.length > 220 ? text.slice(0, 220) + "…" : text));
      return out("queue", "R_PERMIT_REVIEW",
        "This site asks for a typed-data signature (possibly a token permit). Continue only if this is a swap step you started yourself.", lines);
    }

    return out("queue", "R_UNKNOWN_METHOD",
      "KiteGuard does not recognise method \"" + method + "\", so it does not auto-allow it. Continue only if you started this yourself.", lines);
  }

  var api = { POLICY_VERSION: POLICY_VERSION, GUARDED: GUARDED,
              READ_ONLY: READ_ONLY, evaluate: evaluate };
  Object.freeze(READ_ONLY);
  Object.freeze(GUARDED);
  Object.freeze(api);
  try {
    Object.defineProperty(global, "KiteGuardPolicy", {
      value: api, writable: false, configurable: false, enumerable: true
    });
  } catch (e) { global.KiteGuardPolicy = api; }
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
