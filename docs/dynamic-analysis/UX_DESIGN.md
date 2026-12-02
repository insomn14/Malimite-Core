# Dynamic Analysis: ringkasan desain UX (mockup v2)

Status: **mockup untuk review, belum ada kode produk.** v2 dibangun ulang di atas UI terbaru `main` (`web/index.html` @ 9a11f3c). Satu file self-contained: [`wireframes/index.html`](wireframes/index.html). CSS bagian pertama **disalin verbatim** dari `web/index.html` (token, nav, `.tabs`, `.seg`, `.vuln-card`, `.sev-tiles`, `.ae-*`, `.llm-drawer`, `.ui-dlg`, `.chat-*`, `.cfgp-*`, `.go-*`); komponen baru ada di bagian kedua (kelas `dy-*`, `dyn-*`, `verdict`, `intr`, `tier`, `lane`, `park-*`). Teks UI berbahasa Inggris. Screenshot di `wireframes/screenshots/` (1440 px, 1024 px untuk 8 layar kunci).

## IA (berubah dari v1)

- Nav global: Home, Scans, Learned Rules, **Dynamic**, Config. Halaman Dynamic punya sub-nav `.seg` role=tablist **Devices | Probes | Agents** (pola Decompiled; roving tabindex, panah, `1`-`3`; sub-tab terakhir di `localStorage` kunci `malimite.dynSub`). Tidak ada lagi tiga item nav terpisah.
- Scan detail: tab **Dynamic** (dengan counter `.tab-n`) tepat setelah Assessment. Functions/Strings/Resources/Entry Points sudah tidak ada (kini di Decompiled).
- Palet Go-to (Ctrl/Cmd+K) mendapat entri usulan: Dynamic (Devices, Probes, Agents), Sessions, Findings.
- **Tanpa toast.** Umpan balik memakai pola produk: pesan inline di samping tombol (`.triage-msg`), banner (`.alert`, `.ae-banner`), dan label status.

## Layar (16)

| # | Layar | Catatan |
|---|-------|---------|
| 1, 6, 15 | Dynamic › Devices, Probes, Agents | Satu halaman global, tiga sub-view. Status devices: healthy/loading/no runner/offline/denied |
| 2 | Launcher + consent | Consent = dialog `.ui-dlg` (fokus trap, Esc/backdrop batal, Enter terima), bukan modal khusus |
| 3, 12 | Live console, PoC console | Mode fokus; Stop & detach lewat dialog (Alt+Shift+X = kill-switch tanpa dialog) |
| 4, 7, 8 | Scan › Dynamic, Traffic, Compare | Review sesi: verdict per rule, kolom "occurrences triggered" |
| 5, 11 | Vulnerabilities | Satu **kartu per rule** (`.vuln-card`), bukan tabel |
| 9, 14 | AI Assistant, Dynamic agents | Composer asli + mode izin; sub-nav `.seg` Chat / Dynamic agents |
| 10 | HTML report | Badge **DYNAMIC** untuk `DYN-*`, baris "Static engine", Appendix A |
| 13 | PoC results | Diff PocSteps, saran triage |
| 16 | Config › providers | Rujukan: sumber daftar provider untuk composer dan editor agent |

## Keputusan utama

1. **Verdict per rule, bukti per kemunculan** (PLAN §15). Header kartu menampilkan badge verdict (ikon + teks, tidak hanya warna). Panel "Dynamic verification" di body kartu (sebelum AI Fix) mendaftar occurrence yang terpicu ("2 of 3") dengan tautan "View in Decompiled › Class →". Triage tetap berlaku ke semua occurrence. Filter baru "Dynamic verdict". Rule yang tidak dievaluasi mesin native iOS (`rules_not_evaluated`) ditandai "can only be verified dynamically".
2. **Eskalasi satu rule = drawer `.llm-drawer` 520 px**, 3 langkah (Review, Test plan, Authorize). Langkah 3 memanggil dialog consent. Persetujuan AI (kartu `.chat-confirm`) bukan otorisasi: consent tetap muncul setelah Approve.
3. **Batch = modal Select/Log milik Auto Enhance** (`.ae-overlay > .ae-modal`): pilih *rule* (bukan occurrence), tab Select Rules / Activity Log, banner progres, **Cancel Batch**, banner di halaman bila modal ditutup. Probe bersama dimuat sekali.
4. **Assessment drawer**: bagian "Dynamic checking" diberi tombol *Verify dynamically* dan hasil observasi runtime (dirujuk, belum dirender terpisah).
5. **Mode izin di composer**: pill select di `.chat-comp-bar` setelah pill provider dan model (Plan, Ask, Accept edits, Bypass). Pintasan hanya **Alt+M** (Shift+Tab membajak navigasi mundur, temuan a11y v1). Slash `/verify` dan `/plan` (hanya prefill). Bypass: dialog danger + centang, banner merah permanen, chip nav.
6. **Multi-agent mengikuti `agent/runs.py`** (PLAN §7.5): tiap sub-agent = run sendiri (session id anak). Konfirmasi = **park-then-resume**: run berhenti di `awaiting_confirmation`; lane berstatus "Parked". "Antrean persetujuan terpadu" = daftar run yang parkir, berlabel agent; satu submit per run wajib memutuskan **semua** pending id, lalu memulai run lanjutan. Stop = hentikan run (tool_result `cancelled`). Orchestrator menampilkan "await_agents: waiting for N sub-agents, M parked". Restart web menampilkan "Interrupted, resume from transcript".
7. **Provider agent** = built-in terhubung + provider kustom dari Config (badge `custom · openai|anthropic`, model dari daftar tersimpan). Semua provider kustom dan Ollama = tool-use "experimental/unverified". Ollama menampilkan opsi `think`. Tanpa provider eksplisit = "Scan default (...)" (mengikuti default Config). Tautan "Add LLM Provider in Config".
8. **Keselamatan terlihat**: chip REC global, strip INTERCEPTING, safety floor 8 butir, budget bersama, audit log dengan approver. Probe High hanya diaktifkan manusia.

## Overlay dan z-index (sama dengan produk)

nav 100, backdrop drawer 200, drawer 210, `.ae-overlay` dan `.go-ov` 300, `.ui-dlg-ov` 400. Dialog dari dalam drawer atau modal batch muncul di atas keduanya; Esc menutup lapisan paling atas saja dan fokus kembali ke pembuka. Breakpoint mengikuti produk (900/640, drawer 100vw); `prefers-reduced-motion` mematikan animasi.

## Temuan a11y token existing (tidak diubah)

`badge-running` 2.64:1, `badge-medium` 2.86:1, `badge-done` 3.0:1, `badge-high` 3.95:1; `--border` 1.27:1. Token baru (verdict, intrusiveness, REC, DYNAMIC) memakai pasangan >= 4.5:1 dan `--border-strong #8b909a` untuk kontrol. Produk tidak punya `:focus-visible` global; mockup menambahkannya. Dark mode tidak dirancang.

## Open questions untuk engineering

1. Verdict final baru ada setelah session; bisakah correlation engine memberi sinyal inkremental per event?
2. `phase` kill-chain tidak memuat storage/WebView/IPC; perlu field `category` terpisah di model probe.
3. Mode Automated: engine otomasi (flow file) belum didefinisikan.
4. Apakah runner bisa memfilter intercept proxy per-app?
5. Perangkat terputus: kebijakan pembersihan proxy yang tertinggal.
6. Peran terpisah `dynamic:run`, `reveal`, `author`: adakah konsep peran di web server?
7. Bypass: perlu rate limit per tier dan daftar aksi destruktif yang selalu minta konfirmasi?
8. Hash-pinned probe: siapa menandatangani hash saat publish; scope floor (b) harus ditegakkan runner, bukan UI.
9. Stop & detach: tombol memakai dialog (konsisten dengan pola produk), kill-switch keyboard tanpa dialog. Apakah tombol juga harus tanpa dialog?
10. Daftar rule `rules_not_evaluated` di mockup hanya ilustrasi (`MSTG-STORAGE-3`, `MSTG-STORAGE-9`); daftar nyata datang dari scan.
11. Run `RUNS` hanya di memori: resume dari transcript pasca-restart butuh kontrak baru (device state dibaca ulang dari runner).

Batasan: data dummy, tidak ada backend, tidak ada payload Frida. Fitur hanya untuk pengujian terotorisasi.
