/* KiteGuard Chrome extension prototype v0.2.0
 * Keputusan diambil policy.js (file yang sama persis dengan halaman try-it
 * publik, byte-identical). File ini hanya: membungkus provider wallet,
 * menampilkan popup QUEUE/BLOCK, meneruskan atau menolak permintaan.
 * Tidak ada kunci, tidak ada pengiriman dana oleh ekstensi ini.
 */
(function () {
  "use strict";
  if (window.__kiteguardInstalled) return;
  window.__kiteguardInstalled = true;
  var policy = window.KiteGuardPolicy;
  if (!policy) return; /* policy.js harus dimuat lebih dulu (manifest) */
  var GUARDED = policy.GUARDED;
  function evaluate(method, params, origin) {
    return policy.evaluate(method, params, origin);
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
      pre.textContent = decision.lines.join("\n") + "\nAturan: " + decision.rule + " · policy v" + decision.policyVersion;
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
