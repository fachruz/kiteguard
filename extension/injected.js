/* KiteGuard Chrome extension prototype v0.1.0
 * Prinsip: model/situs mengusulkan, aturan deterministik memutuskan.
 * - eth_sign (tanda tangan buta)            -> BLOCK, tidak diteruskan
 * - approve unlimited / setApprovalForAll   -> BLOCK, tidak diteruskan
 * - permit typed-data unlimited             -> BLOCK, tidak diteruskan
 * - transaksi / tanda tangan lain           -> QUEUE, popup KiteGuard dulu,
 *                                              pengguna klik Lanjut/Tolak
 * - metode baca (saldo, chain, akun)        -> lewat langsung
 * Tidak ada kunci, tidak ada pengiriman dana oleh ekstensi ini.
 */
(function () {
  "use strict";
  if (window.__kiteguardInstalled) return;
  window.__kiteguardInstalled = true;

  var UNLIMITED = (1n << 200n);
  var GUARDED = {
    eth_sendTransaction: 1,
    eth_sign: 1,
    personal_sign: 1,
    eth_signTypedData: 1,
    eth_signTypedData_v3: 1,
    eth_signTypedData_v4: 1,
    wallet_sendCalls: 1
  };

  function shortAddr(a) {
    a = String(a || "");
    return a.length > 14 ? a.slice(0, 8) + "…" + a.slice(-6) : a;
  }
  function word(data, i) {
    // i-th 32-byte word after 4-byte selector, as BigInt (0 if absent)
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

  /* Pure decision function — also used by the node test harness. */
  function evaluate(method, params, origin) {
    params = Array.isArray(params) ? params : [];
    var lines = ["Situs: " + (origin || location.origin), "Metode: " + method];

    if (method === "eth_sign") {
      return { verdict: "block", title: "BLOCK — Berhenti",
        reason: "eth_sign meminta tanda tangan hash buta. Kamu tidak bisa melihat apa yang kamu setujui, jadi KiteGuard tidak meneruskannya ke wallet.",
        lines: lines };
    }

    if (method === "eth_sendTransaction") {
      var tx = params[0] || {};
      var data = String(tx.data || tx.input || "0x");
      var sel = data.slice(0, 10).toLowerCase();
      lines.push("Tujuan: " + shortAddr(tx.to || "(kontrak baru)"));
      lines.push("Nilai native: " + weiToNative(tx.value) + " (satuan jaringan aktif)");

      if (sel === "0x095ea7b3") { // approve(spender, amount)
        var spender = addrWord(data, 0), amount = word(data, 1);
        lines.push("Jenis: approve token ke " + shortAddr(spender));
        if (amount >= UNLIMITED) {
          return { verdict: "block", title: "BLOCK — Berhenti",
            reason: "Approval UNLIMITED ke " + shortAddr(spender) + ". Sekali disetujui, pihak itu bisa menguras tokenmu kapan saja. Tidak diteruskan ke wallet.",
            lines: lines };
        }
        return { verdict: "queue", title: "QUEUE — Tunggu kamu",
          reason: "Approval token terbatas ke " + shortAddr(spender) + ". Pastikan ini memang DEX/kontrak yang kamu tuju, lalu lanjut.",
          lines: lines };
      }
      if (sel === "0xa22cb465") { // setApprovalForAll(operator, approved)
        var op = addrWord(data, 0), approved = word(data, 1) !== 0n;
        lines.push("Jenis: setApprovalForAll ke " + shortAddr(op));
        if (approved) {
          return { verdict: "block", title: "BLOCK — Berhenti",
            reason: "setApprovalForAll memberi " + shortAddr(op) + " kuasa atas SEMUA NFT/token koleksi ini. Tidak diteruskan ke wallet.",
            lines: lines };
        }
        return { verdict: "queue", title: "QUEUE — Tunggu kamu",
          reason: "Mencabut approval semua (setApprovalForAll = false) ke " + shortAddr(op) + ". Ini arah aman.",
          lines: lines };
      }
      if (sel === "0xa9059cbb" || sel === "0x23b872dd") {
        lines.push("Jenis: transfer token");
        return { verdict: "queue", title: "QUEUE — Tunggu kamu",
          reason: "Transfer token keluar dari wallet-mu. Cek tujuan dan jumlah di popup wallet sesudah ini.",
          lines: lines };
      }
      if (data.length > 2) lines.push("Jenis: panggilan kontrak (" + sel + ")");
      return { verdict: "queue", title: "QUEUE — Tunggu kamu",
        reason: "Transaksi dari situs ini. Kalau ini memang swap/transfer yang barusan kamu klik, lanjut ke wallet.",
        lines: lines };
    }

    if (method === "personal_sign") {
      var msg = hexToText(params[0]);
      lines.push("Isi pesan: " + (msg.length > 220 ? msg.slice(0, 220) + "…" : msg));
      return { verdict: "queue", title: "QUEUE — Tunggu kamu",
        reason: "Situs meminta tanda tangan pesan. Baca isinya di atas — jangan lanjut kalau ada kata approve/permit/transfer yang tidak kamu kenali.",
        lines: lines };
    }

    if (method.indexOf("eth_signTypedData") === 0) {
      var raw = params[1];
      var text = typeof raw === "string" ? raw : JSON.stringify(raw || {});
      var unlimited = false, spender2 = "";
      try {
        var parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        var m = (parsed && parsed.message) || {};
        var amt = m.value != null ? m.value : m.amount;
        if (amt != null && BigInt(String(amt)) >= UNLIMITED) unlimited = true;
        spender2 = m.spender || "";
      } catch (e) { /* parse gagal -> tetap QUEUE di bawah */ }
      if (unlimited) {
        return { verdict: "block", title: "BLOCK — Berhenti",
          reason: "Permit tanda tangan UNLIMITED" + (spender2 ? " ke " + shortAddr(spender2) : "") + ". Ini bisa menguras token tanpa transaksi on-chain. Tidak diteruskan ke wallet.",
          lines: lines };
      }
      lines.push("Data: " + (text.length > 220 ? text.slice(0, 220) + "…" : text));
      return { verdict: "queue", title: "QUEUE — Tunggu kamu",
        reason: "Situs meminta tanda tangan typed-data (bisa berupa permit/izin token). Lanjut hanya kalau ini langkah swap yang kamu mulai sendiri.",
        lines: lines };
    }

    if (method === "wallet_sendCalls") {
      return { verdict: "queue", title: "QUEUE — Tunggu kamu",
        reason: "Situs meminta batch transaksi (wallet_sendCalls). Lanjut hanya kalau kamu yang memulainya.",
        lines: lines };
    }

    return { verdict: "allow", title: "ALLOW", reason: "", lines: lines };
  }
  window.__kiteguardEvaluate = evaluate;

  /* Popup overlay (shadow DOM supaya CSS situs tidak mengganggu) */
  function askUser(decision) {
    return new Promise(function (resolve) {
      var host = document.createElement("div");
      host.style.cssText = "position:fixed;inset:0;z-index:2147483647;background:rgba(10,12,20,.55);display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif";
      var card = document.createElement("div");
      var isBlock = decision.verdict === "block";
      card.style.cssText = "background:#fff;color:#14161f;max-width:420px;width:92%;border-radius:16px;padding:20px;box-shadow:0 18px 50px rgba(0,0,0,.35)";
      var h = document.createElement("div");
      h.textContent = "🛡 KiteGuard — " + decision.title;
      h.style.cssText = "font-weight:800;font-size:18px;color:" + (isBlock ? "#c81e1e" : "#b45309");
      var p = document.createElement("p");
      p.textContent = decision.reason;
      p.style.cssText = "font-size:14px;line-height:1.5;margin:10px 0";
      var pre = document.createElement("div");
      pre.textContent = decision.lines.join("\n");
      pre.style.cssText = "font-size:12px;white-space:pre-wrap;word-break:break-all;background:#f3f4f6;border-radius:10px;padding:10px;margin:0 0 14px";
      var row = document.createElement("div");
      row.style.cssText = "display:flex;gap:10px;justify-content:flex-end";
      function btn(label, bg, val) {
        var b = document.createElement("button");
        b.textContent = label;
        b.style.cssText = "border:0;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;background:" + bg + ";color:#fff";
        b.onclick = function () { host.remove(); resolve(val); };
        return b;
      }
      if (isBlock) {
        row.appendChild(btn("Tutup — jangan teruskan", "#c81e1e", false));
      } else {
        row.appendChild(btn("Tolak", "#6b7280", false));
        row.appendChild(btn("Lanjut ke wallet", "#15803d", true));
      }
      card.appendChild(h); card.appendChild(p); card.appendChild(pre); card.appendChild(row);
      host.appendChild(card);
      (document.body || document.documentElement).appendChild(host);
    });
  }

  var wrapped = new WeakSet();
  function wrapProvider(provider) {
    if (!provider || typeof provider.request !== "function" || wrapped.has(provider)) return;
    wrapped.add(provider);
    var original = provider.request.bind(provider);
    var guarded = function (args) {
      var method = args && args.method;
      if (!GUARDED[method]) return original(args);
      var decision = evaluate(method, args.params, location.origin);
      if (decision.verdict === "allow") return original(args);
      return askUser(decision).then(function (proceed) {
        if (!proceed) {
          var err = new Error("KiteGuard " + decision.verdict.toUpperCase() + ": " + decision.reason);
          err.code = 4001;
          throw err;
        }
        return original(args);
      });
    };
    try { provider.request = guarded; }
    catch (e) {
      try { Object.defineProperty(provider, "request", { value: guarded, writable: true, configurable: true }); }
      catch (e2) { /* provider terkunci — tidak bisa dijaga dari sini */ }
    }
  }

  function scan() {
    if (window.ethereum) {
      wrapProvider(window.ethereum);
      if (Array.isArray(window.ethereum.providers)) window.ethereum.providers.forEach(wrapProvider);
    }
    if (window.bitkeep && window.bitkeep.ethereum) wrapProvider(window.bitkeep.ethereum);
    if (window.bitget && window.bitget.ethereum) wrapProvider(window.bitget.ethereum);
  }
  window.addEventListener("eip6963:announceProvider", function (ev) {
    if (ev.detail && ev.detail.provider) wrapProvider(ev.detail.provider);
  });
  scan();
  var tries = 0;
  var timer = setInterval(function () { scan(); if (++tries > 100) clearInterval(timer); }, 100);
})();
