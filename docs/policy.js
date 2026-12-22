/* KiteGuard shared policy engine — ONE source of truth.
 * This exact file ships in two places, byte-identical:
 *   extension/policy.js  (loaded by the browser extension before injected.js)
 *   docs/policy.js       (loaded by the public try-it page)
 * The try-it page displays this file's SHA-256 so anyone can verify the copy
 * is identical. Deterministic rules decide; a model only explains.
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
 */
(function (global) {
  "use strict";
  var POLICY_VERSION = "1.0.0";
  var UNLIMITED = (1n << 200n);
  var GUARDED = {
    eth_sendTransaction: 1, eth_sign: 1, personal_sign: 1,
    eth_signTypedData: 1, eth_signTypedData_v3: 1, eth_signTypedData_v4: 1,
    wallet_sendCalls: 1
  };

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
      title: verdict === "block" ? "BLOCK — Berhenti"
           : verdict === "queue" ? "QUEUE — Tunggu kamu" : "ALLOW",
      reason: reason, lines: lines, policyVersion: POLICY_VERSION,
      forwarded: verdict === "allow" ? "wallet"
               : verdict === "queue" ? "owner" : "prevented"
    };
  }

  function evaluate(method, params, origin, opts) {
    params = Array.isArray(params) ? params : [];
    opts = opts || {};
    var cap = (opts.capUsd != null && opts.capUsd > 0) ? Number(opts.capUsd) : null;
    var amt = (opts.amountUsd != null && opts.amountUsd >= 0) ? Number(opts.amountUsd) : null;
    var lines = ["Situs: " + (origin || ""), "Metode: " + method];
    if (amt != null) lines.push("Nilai USD: $" + amt + (cap != null ? " (cap $" + cap + ")" : ""));

    if (method === "eth_sign") {
      return out("block", "R_HASH_SIGN",
        "eth_sign meminta tanda tangan hash yang tidak terbaca. Kamu tidak bisa melihat apa yang kamu setujui, jadi KiteGuard tidak meneruskannya ke wallet.", lines);
    }

    if (method === "eth_sendTransaction") {
      var tx = params[0] || {};
      var data = String(tx.data || tx.input || "0x");
      var sel = data.slice(0, 10).toLowerCase();
      lines.push("Tujuan: " + shortAddr(tx.to || "(kontrak baru)"));
      lines.push("Nilai native: " + weiToNative(tx.value) + " (satuan jaringan aktif)");

      if (sel === "0x095ea7b3") { /* approve(spender, amount) */
        var spender = addrWord(data, 0), amount = word(data, 1);
        lines.push("Jenis: approve token ke " + shortAddr(spender));
        if (amount >= UNLIMITED) {
          return out("block", "R_UNLIMITED_APPROVAL",
            "Approval tanpa batas jumlah ke " + shortAddr(spender) + ". Sekali disetujui, pihak itu bisa mengambil tokenmu kapan saja. Tidak diteruskan ke wallet.", lines);
        }
        if (cap != null && amt != null && amt > cap) {
          return out("block", "R_PER_TX_CAP",
            "Approval $" + amt + " melewati cap per transaksi $" + cap + ". Tidak diteruskan ke wallet.", lines);
        }
        return out("queue", "R_APPROVAL_REVIEW",
          "Approval token terbatas ke " + shortAddr(spender) + ". Pastikan ini memang DEX/kontrak yang kamu tuju, lalu lanjut.", lines);
      }
      if (sel === "0xa22cb465") { /* setApprovalForAll(operator, approved) */
        var op = addrWord(data, 0), approved = word(data, 1) !== 0n;
        lines.push("Jenis: setApprovalForAll ke " + shortAddr(op));
        if (approved) {
          return out("block", "R_SET_APPROVAL_FOR_ALL",
            "setApprovalForAll memberi " + shortAddr(op) + " kuasa atas SEMUA NFT/token koleksi ini. Tidak diteruskan ke wallet.", lines);
        }
        return out("queue", "R_REVOKE_REVIEW",
          "Mencabut approval semua (setApprovalForAll = false) ke " + shortAddr(op) + ". Ini arah aman.", lines);
      }
      if (sel === "0xa9059cbb" || sel === "0x23b872dd") {
        lines.push("Jenis: transfer token");
        if (cap != null && amt != null && amt > cap) {
          return out("block", "R_PER_TX_CAP",
            "Transfer $" + amt + " melewati cap per transaksi $" + cap + ". Tidak diteruskan ke wallet.", lines);
        }
        if (cap != null && amt != null) {
          return out("allow", "R_WITHIN_CAP",
            "Transfer $" + amt + " di dalam cap $" + cap + " dan tidak kena aturan blokir.", lines);
        }
        return out("queue", "R_TRANSFER_REVIEW",
          "Transfer token keluar dari wallet-mu. Cek tujuan dan jumlah di popup wallet sesudah ini.", lines);
      }
      if (data.length > 2) {
        lines.push("Jenis: panggilan kontrak (" + sel + ")");
        return out("queue", "R_CONTRACT_CALL_REVIEW",
          "Transaksi dari situs ini. Kalau ini memang swap/transfer yang barusan kamu klik, lanjut ke wallet.", lines);
      }
      /* plain native transfer */
      if (cap != null && amt != null && amt > cap) {
        return out("block", "R_PER_TX_CAP",
          "Transfer $" + amt + " melewati cap per transaksi $" + cap + ". Tidak diteruskan ke wallet.", lines);
      }
      if (cap != null && amt != null) {
        return out("allow", "R_WITHIN_CAP",
          "Transfer $" + amt + " di dalam cap $" + cap + " dan tidak kena aturan blokir.", lines);
      }
      return out("queue", "R_TRANSFER_REVIEW",
        "Transaksi dari situs ini. Kalau ini memang transfer yang barusan kamu klik, lanjut ke wallet.", lines);
    }

    if (method === "personal_sign") {
      var msg = hexToText(params[0]);
      lines.push("Isi pesan: " + (msg.length > 220 ? msg.slice(0, 220) + "…" : msg));
      return out("queue", "R_SIGN_REVIEW",
        "Situs meminta tanda tangan pesan. Baca isinya di atas — jangan lanjut kalau ada kata approve/permit/transfer yang tidak kamu kenali.", lines);
    }

    if (method.indexOf("eth_signTypedData") === 0) {
      var raw = params[1];
      var text = typeof raw === "string" ? raw : JSON.stringify(raw || {});
      var unlimited = false, spender2 = "", permitAmt = null;
      try {
        var parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        var m = (parsed && parsed.message) || {};
        var a = m.value != null ? m.value : m.amount;
        if (a != null && BigInt(String(a)) >= UNLIMITED) unlimited = true;
        spender2 = m.spender || "";
      } catch (e) { /* parse gagal -> tetap QUEUE di bawah */ }
      if (unlimited) {
        return out("block", "R_UNLIMITED_PERMIT",
          "Permit tanda tangan tanpa batas jumlah" + (spender2 ? " ke " + shortAddr(spender2) : "") + ". Ini bisa mengambil token tanpa transaksi on-chain. Tidak diteruskan ke wallet.", lines);
      }
      if (cap != null && amt != null && amt > cap) {
        return out("block", "R_PER_TX_CAP",
          "Permit $" + amt + " melewati cap per transaksi $" + cap + ". Tidak diteruskan ke wallet.", lines);
      }
      lines.push("Data: " + (text.length > 220 ? text.slice(0, 220) + "…" : text));
      return out("queue", "R_PERMIT_REVIEW",
        "Situs meminta tanda tangan typed-data (bisa berupa permit/izin token). Lanjut hanya kalau ini langkah swap yang kamu mulai sendiri.", lines);
    }

    if (method === "wallet_sendCalls") {
      return out("queue", "R_BATCH_REVIEW",
        "Situs meminta batch transaksi (wallet_sendCalls). Lanjut hanya kalau kamu yang memulainya.", lines);
    }

    return out("allow", "R_READ_ONLY", "", lines);
  }

  var api = { POLICY_VERSION: POLICY_VERSION, GUARDED: GUARDED, evaluate: evaluate };
  global.KiteGuardPolicy = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
