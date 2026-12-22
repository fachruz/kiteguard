# KiteGuard Ekstensi Chrome — cara pasang (sekali saja, ±1 menit)

Opsional — untuk uji lokal saja, penilaian proyek tidak mewajibkan memasang ini.
Kalau menguji, pakai profil browser sekali pakai dengan wallet kosong/uji.
Keputusan diambil `policy.js`, file yang sama persis (byte-identical) dengan
yang dijalankan halaman try-it publik.

Ini versi paling simpel: pasang sekali, sesudah itu tidak ada tempel-tempel URI,
tidak ada Project ID, tidak ada halaman perantara.

1. Ekstrak file `kiteguard-extension-v1.0.8.zip` jadi folder `kiteguard-extension`.
2. Di Chrome PC buka `chrome://extensions`.
3. Nyalakan **Developer mode** (saklar kanan atas).
4. Klik **Load unpacked**, pilih folder `kiteguard-extension`.
5. Selesai. Buka DEX/dApp seperti biasa, hubungkan MetaMask/Bitget seperti biasa.

## Cara pakainya sesudah terpasang

Tidak ada langkah tambahan. Setiap situs meminta transaksi atau tanda tangan:

- Konfirmasi muncul di **jendela milik ekstensi** (bukan di halaman situs),
  dengan teks yang dibangun background dari permintaan itu sendiri.
  Menutup jendela itu = menolak. Jujur soal batas: situs jahat BISA
  melewati pembungkus ini karena berbagi realm JavaScript dengan halaman;
  deskripsinya: memperingatkan request dari situs kooperatif. Perlindungan
  nyata melawan situs jahat butuh penegakan di level wallet/akun, di luar
  halaman.
- **BLOCK** (merah) — hanya format approval/permit langsung tertentu yang
  didekode policy: approval/increaseAllowance/increaseApproval unlimited,
  Permit2 dan permit typed jumlah maksimum, permit DAI `allowed:true`
  (typed dan on-chain), permit EIP-2612 unlimited, setApprovalForAll,
  panggilan terblokir yang dibungkus wallet_sendCalls/multicall, tanda
  tangan buta `eth_sign`: bawaan-nya ditolak KiteGuard, **tidak diteruskan
  ke wallet**. Tombol utama **Close — do not forward**. Kalau kamu memang sadar
  dan tetap mau lanjut (mis. DEX tepercaya meminta approval unlimited), ada
  jalan dua langkah di jendela ekstensi: klik tautan kecil **I understand the
  risk**, baca peringatan kedua (spender siapa, apa yang bisa dikuras, saran
  approval terbatas), baru tombol **Continue anyway** muncul. Klik itu
  meneruskan permintaan yang sudah di-snapshot persis seperti yang dievaluasi
  ke MetaMask, yang tetap penandatangan terakhir. Setiap override tercatat
  sebagai receipt (lihat Riwayat receipt di bawah).
- **QUEUE** (kuning) — transaksi/tanda tangan lain: jendela KiteGuard muncul
  dulu dengan alasannya. Klik **Continue to wallet** kalau memang kamu yang
  memulai, baru popup MetaMask/Bitget muncul. Klik **Reject** kalau bukan kamu.
- Metode baca (cek saldo, jaringan) lewat langsung tanpa popup.

## Riwayat receipt (v1.0.3)

Setiap keputusan BLOCK, override, dan QUEUE (Continue/Reject) tercatat sebagai
receipt terpusat di `chrome.storage.local` — bukan lagi di penyimpanan tiap
situs. Klik ikon KiteGuard di toolbar (atau halaman options ekstensi) untuk
melihatnya, terbaru dulu: verdict, rule, versi policy, waktu, situs,
spender/tujuan, override ya/tidak. Ada tombol **Export JSON** dan
**Clear history** (dengan konfirmasi). Receipt tidak dikirim ke server mana
pun. Izin manifest satu-satunya adalah `storage`, untuk riwayat ini.
Receipt lama versi 1.0.2 yang tersimpan di localStorage tiap situs tidak
dimigrasi; dibiarkan di tempatnya.

## Jujur soal batas prototype ini

- Belum diuji di Chrome PC-mu dengan DEX sungguhan — itu uji pertamanya.
- Menjaga provider yang dipakai situs (window.ethereum / EIP-6963 / Bitget),
  termasuk di dalam iframe. Situs yang memakai jalur wallet lain (mis.
  WalletConnect QR dari HP) tidak melewati ekstensi ini.
- Situs jahat bisa melewati ekstensi ini (berbagi realm JavaScript dengan
  halaman; halaman tes hostile `docs/hostile-test.html` mencatat
  serangannya). Deskripsi jujurnya: **memperingatkan permintaan dari situs
  kooperatif**, bukan perlindungan melawan situs jahat.
- Ekstensi tidak memegang kunci, tidak bisa mengirim dana, dan tidak mengubah
  transaksi — hanya meneruskan atau menolak permintaan situs.
- Belum ada cap USD di versi ini: semua transaksi QUEUE (kamu yang memutuskan),
  yang berbahaya pola-nya BLOCK otomatis. Cap USD menyusul sesudah uji pertama.
- Karena dimuat manual (Load unpacked), Chrome kadang menampilkan pengingat
  developer mode saat dibuka — itu normal untuk prototype, bukan virus.

Uji aman pertama yang disarankan: buka DEX yang biasa kamu pakai, lakukan swap
kecil di bawah $1 yang memang kamu rencanakan. Popup KiteGuard harus muncul
sebelum popup wallet. Screenshot popup-nya = bukti uji pertama.
