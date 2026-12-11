# Malimite-Core — Rencana Dynamic Analysis

> Status: **proposal / belum diimplementasi**. Disinkronkan dengan `main` @ `9a11f3c` (revisi 2; sebelumnya `e2b8b39`). Perubahan `main` yang memengaruhi rencana: `agent/runs.py` (run chat di background), custom LLM provider, triage per `RuleId`, tab **Decompiled**, iOS native engine, dialog in-app — lihat §15.
> Desain UI/UX: lihat `UX_DESIGN.md` dan `wireframes/` di folder yang sama (dikerjakan agent UI/UX terpisah). Dokumen ini adalah kontrak teknis yang menjadi constraint desain tersebut.

---

## 1. Tujuan, non-tujuan, dan prinsip

### 1.1 Masalah yang diselesaikan
Malimite-Core hari ini 100% **static**: Ghidra (iOS) / JADX (Android) → rule MASTG/MSTG → LLM. Akibatnya:

| Keterbatasan static | Dampak sekarang | Yang diberikan dynamic |
|---|---|---|
| Rule berbasis regex menghasilkan *false positive* (mis. `MSTG-STORAGE-*` match string yang tidak pernah dieksekusi) | Reviewer harus triase manual | **Verdict dinamis** per finding: terbukti / tidak terbukti di runtime |
| Kontrol "ABSENT/UNKNOWN" pada Assessment tidak bisa dibuktikan (apalagi bila ada bytecode VM / packer) | `UNKNOWN` dilaporkan apa adanya | Observasi runtime: apakah pinning / root-check / anti-Frida benar-benar ditegakkan |
| Traffic jaringan, isi `SharedPreferences`/Keychain, plaintext sebelum enkripsi tidak terlihat dari kode | Tidak ada bukti eksploitasi | Capture traffic (mitmproxy), hook crypto/storage, diff filesystem |
| Tab **Offensive** + `recommend_hook_targets` hanya menghasilkan *rekomendasi* & zip skrip Frida | User harus menjalankan sendiri di luar Malimite | Malimite menjalankan, merekam, dan menautkan hasilnya ke finding |

### 1.2 Non-tujuan (eksplisit)
- Bukan debugger interaktif / pengganti Frida REPL / objection. Fokus: **sesi terstruktur yang terekam & dapat direproduksi**.
- Bukan fuzzing otomatis atau exploit automation. Probe bersifat observasi; probe "active/bypass" hanya dengan konfirmasi manusia.
- Bukan sandbox malware analysis. Target: aplikasi yang **diotorisasi** untuk diuji.
- Tidak mengganti static pipeline — dynamic adalah lapisan tambahan yang opsional; scan tanpa dynamic harus berperilaku persis seperti sekarang.

### 1.3 Prinsip arsitektur
1. **Additive & opt-in** — tanpa runner terhubung, seluruh fitur tersembunyi/disabled dengan empty-state jelas; tidak ada regresi pada alur scan.
2. **Eksekusi di luar web server** — web container tidak punya adb/USB dan di-bind ke `127.0.0.1`; kode yang mengendalikan device hidup di proses **Runner** terpisah (blast radius terisolasi).
3. **Reuse pola yang sudah ada** — job runner ala `auto_enhance.py`, SSE ala `/chat`, kartu konfirmasi human-in-the-loop ala `propose_finding`, kolom `Source` di tabel `Vulnerabilities`, `regenerate_report`.
4. **Evidence-first** — setiap klaim dinamis menunjuk ke event/flow konkret (id + timestamp + stack), bukan ringkasan LLM.
5. **Aman secara default** — consent gate, allowlist device, redaksi data sensitif, kill-switch, tidak ada "shell bebas" dari web ke device.
6. **Testable tanpa device** — seluruh orkestrasi diuji dengan `FakeBackend`; emulator hanya untuk smoke test terjadwal.

---

## 2. Arsitektur

```
 Browser (SPA)                         Web service (FastAPI, container)                Runner host (host/VM dengan adb/USB)
┌──────────────────┐   REST + SSE    ┌───────────────────────────────────────┐  WS   ┌───────────────────────────────────┐
│ Tab "Dynamic"    │◄───────────────►│ web/app/dynamic/                      │◄─────►│ runner/ (malimite-runner)         │
│ Devices          │                 │  routes.py     REST + SSE             │ (outb.│  ├─ backends/                     │
│ Live console     │                 │  sessions.py   state machine, job reg  │ dari  │  │   android_adb.py  (adb+frida)  │
│ Probe Library    │                 │  runners.py    registry + WS hub       │ runner│  │   ios_frida.py    (usbmux)     │
│ Finding evidence │                 │  store.py      dynamic.sqlite (WAL)    │ ke    │  │   fake.py         (test)       │
└──────────────────┘                 │  correlate.py  rule→probe→verdict      │ web)  │  ├─ frida_host.py  attach/spawn   │
                                     │  findings.py   → Vulnerabilities(src=  │       │  ├─ mitm.py        mitmproxy addon│
   AI Assistant (agent/tools.py) ───►│                dynamic)                │       │  ├─ logcat.py / syslog.py         │
   tool baru + kartu konfirmasi      │  export.py     dynamic_summary.json    │       │  ├─ fsdiff.py                     │
                                     └───────────┬───────────────────────────┘       │  └─ safety.py   allowlist, kill   │
                                                 │ scan_dir/<id>/                    └──────────────┬────────────────────┘
                                                 │  scan.sqlite (Java-owned, existing)              │ USB / adb / wifi
                                                 │  dynamic.sqlite (web-owned, baru)                ▼
                                                 │  dynamic_summary.json  ──► ReportRenderer   Android emulator/device
                                                 │  dyn_artifacts/ (har, png, fsdiff)          iOS jailbroken device
                                                 ▼
                              Java core: HtmlReporter / SarifExporter membaca dynamic_summary.json
```

### 2.1 Keputusan desain & alasannya

| # | Keputusan | Alasan (terikat ke kode yang ada) | Alternatif yang ditolak |
|---|---|---|---|
| A1 | **Runner = proses Python terpisah** (`runner/`), terhubung **outbound** via WebSocket ke web (`/api/v1/runners/connect`, token per runner) | `web.Dockerfile` tidak punya adb/USB, port 7070 loopback-only; runner outbound tidak perlu membuka port di host device & jalan lewat NAT/VPN | Web langsung memanggil `adb` (butuh `--privileged`/USB passthrough di container → memperluas attack surface); runner sebagai HTTP server (perlu expose port + auth dua arah) |
| A2 | **Frida** sebagai mesin instrumentasi utama; **mitmproxy** (addon, mode regular + transparent opsional) untuk traffic | Repo sudah berbicara Frida (tab Offensive, `recommend_hook_targets`, `offensive_phases.py`, kit zip); mitmproxy punya API addon Python → mudah di-stream sebagai event | Xposed/LSPosed (hanya Android, butuh Magisk), Burp (tidak scriptable headless), Objection sebagai dependensi (wrapper tambahan tanpa nilai) |
| A3 | **DB baru `dynamic.sqlite`** milik web (WAL), bukan menambah tabel ke SQLite milik Java | `SqliteStore` (Java) memiliki schema scan; event dinamis bisa puluhan ribu baris/sesi + ditulis konkuren — hindari lock contention & coupling release Java↔Python | Menambah tabel di scan DB (sudah ada precedent `_ensure_triage_columns`, tapi volume event berbeda kelas dengan finding) |
| A4 | **Finding dinamis masuk ke `Vulnerabilities`** dengan `RuleId` berprefiks **`DYN-`** (mis. `DYN-net.cleartext-1`), `Source='dynamic'` + kolom baru `DynVerdict`, `DynSessionId`, `DynEvidenceRef` (safe-add, pola `_ensure_triage_columns`/`_SOURCE_COLUMN` di `db.py`) | Satu-satunya cara agar Triage, AI Fix, Auto Enhance, tab Vulnerabilities, `--fail-on`, SARIF langsung bekerja tanpa jalur kode paralel. **Java tidak membaca kolom `Source`** — `HtmlReporter.buildFindings` menurunkan sumber dari prefix `RuleId` (`AI-`→AI_ASSISTANT, `LLM-`→LLM, lainnya MASTG), jadi prefix `DYN-` + cabang `DYNAMIC` baru di `HtmlReporter` wajib | Tabel finding terpisah (duplikasi seluruh pipeline triase/report) |
| A5 | **Report/SARIF membaca `dynamic_summary.json`** (diekspor Python), bukan membaca `dynamic.sqlite` dari Java | `regenerate_report` memanggil `io.malimite.core.ReportRenderer <scan_dir>`; Java cukup parse satu JSON kecil (seperti `scan.json`) → tidak perlu JDBC ke DB kedua | Java membuka `dynamic.sqlite` langsung |
| A6 | **Probe = manifest YAML + skrip JS** di `probes/` (repo root), divalidasi saat load | Probe adalah unit yang dipetakan ke rule/kontrol; manifest memungkinkan UI filter (platform/fase/intrusiveness) dan correlation engine deklaratif | Skrip JS bebas tanpa metadata (tidak bisa dikorelasikan/diaudit) |
| A7 | **Tidak ada endpoint "run arbitrary shell/JS"** dari web ke device. Hanya probe terdaftar (hash-pinned) + parameter tervalidasi | Mencegah web service yang ter-kompromi / prompt injection pada AI Assistant menjadi RCE ke device & host | REPL bebas di UI (dapat ditambahkan nanti sebagai mode "Advanced" terpisah dengan consent tambahan) |
| A8 | **Event streaming: SSE** (web→browser), **WS** (runner↔web) | SPA sudah memakai SSE untuk chat (`StreamingResponse text/event-stream`); tanpa dependensi frontend baru | WebSocket ke browser (tidak ada precedent, perlu auth handling berbeda) |
| A9 | **Platform order: Android emulator dulu**, lalu Android device, lalu iOS | Emulator = reproducible, bisa headless di CI; iOS butuh device jailbroken (tidak bisa di CI) | iOS-first (hambatan setup terbesar) |

### 2.2 Komponen baru & lokasi

| Path | Isi | Bahasa |
|---|---|---|
| `runner/` (paket `malimite_runner`, entrypoint `malimite-runner`) | Backends, Frida host, mitm addon, logcat/syslog, fsdiff, safety | Python 3.10+ (selaras `web/`), dependensi: `frida`, `frida-tools` (opsional), `mitmproxy`, `websockets`, `pyyaml` |
| `probes/` | `catalog.yaml` index + `android/*.yaml+.js`, `ios/*.yaml+.js`, `lib/` (helper JS bersama: redaksi, stack trace, throttle) | YAML + JS (Frida) |
| `web/app/dynamic/` | `routes.py`, `sessions.py`, `runners.py`, `store.py`, `correlate.py`, `findings.py`, `export.py`, `probe_catalog.py`, `models.py` | Python |
| `web/app/agent/tools.py` (modifikasi) | Tool baru (lihat §7) | Python |
| `web/index.html` (modifikasi) | Tab **Dynamic**, halaman **Devices**, komponen live console (implementasi mengikuti `UX_DESIGN.md`) | vanilla JS/CSS |
| `core/.../HtmlReporter.java`, `SarifExporter.java`, `ReportRenderer.java` (modifikasi) | Baca `dynamic_summary.json`; seksi "Dynamic Verification" + properti SARIF | Java |
| `core/src/main/resources/report-template/va-report-*.html` (modifikasi) | Seksi laporan dinamis + badge verdict | HTML |
| `deploy/runner.Dockerfile`, `deploy/web-compose.yml` (profile `dynamic`) | Image runner untuk emulator headless (Linux + KVM) | Docker |
| `tools/malimite-ci/` (modifikasi) | Flag `--dynamic`, gate verdict | Python |

---

## 3. Model data

### 3.1 `dynamic.sqlite` (per scan, `scan_dir/<scan_id>/dynamic.sqlite`, WAL, dibuat lazily)

```sql
dyn_sessions(
  session_id TEXT PK, scan_id TEXT, runner_id TEXT, device_id TEXT, device_label TEXT,
  platform TEXT,                -- ANDROID | IOS
  state TEXT,                   -- created|preparing|running|paused|stopping|done|error|aborted|device_lost
  mode TEXT,                    -- manual | guided | automated
  package TEXT, app_version TEXT, build_sha256 TEXT,   -- sha256 APK/IPA: reproducibility + compare antar build
  static_engine TEXT,           -- engine scan statis: ios_engine ('native'|'') / decompiler ('jadx'|'asc') — dicatat di report
  probes_json TEXT,             -- [{id, version, sha256, params}]  (hash-pinned)
  options_json TEXT,            -- intercept_traffic, pinning_bypass, fsdiff, screenshots, retention
  consent_json TEXT,            -- {user, ts, statement_version, scope_note}
  created_at INTEGER, started_at INTEGER, finished_at INTEGER, error TEXT,
  ci_pipeline_url TEXT, ci_commit_sha TEXT, ci_triggered_by TEXT   -- reuse provenance existing
)
dyn_events(
  id INTEGER PK, session_id TEXT, seq INTEGER, ts_ms INTEGER,
  source TEXT,                  -- frida|mitm|logcat|fsdiff|ui|runner
  kind TEXT,                    -- namespace.dot: crypto.cipher.init, storage.prefs.write, net.http, file.write, webview.load, intent.recv, detect.root, ...
  probe_id TEXT, severity_hint TEXT, thread TEXT,
  stack_json TEXT, data_json TEXT, redacted INTEGER DEFAULT 1,
  UNIQUE(session_id, seq)
)  -- index (session_id, kind), (session_id, ts_ms)
dyn_flows(
  flow_id TEXT PK, session_id TEXT, seq INTEGER, ts_ms INTEGER,
  method TEXT, scheme TEXT, host TEXT, port INTEGER, path TEXT, status INTEGER,
  req_headers_json TEXT, req_body_ref TEXT, resp_headers_json TEXT, resp_body_ref TEXT,
  tls_pinned INTEGER, cleartext INTEGER, size_req INTEGER, size_resp INTEGER, redacted INTEGER DEFAULT 1
)
dyn_artifacts(artifact_id TEXT PK, session_id TEXT, kind TEXT, -- screenshot|har|fsdiff|logcat|pcap
              path TEXT, sha256 TEXT, size INTEGER, ts_ms INTEGER)
dyn_verdicts(
  id INTEGER PK, session_id TEXT,
  vuln_id INTEGER NULL,         -- baris representatif; NULL = temuan baru dari dynamic
  rule_id TEXT, verdict TEXT,    -- **per rule** (selaras kartu per rule & triage per RuleId di `main`)
                                 -- CONFIRMED|NOT_REPRODUCED|INCONCLUSIVE|NOT_TESTED
  reason TEXT, evidence_refs_json TEXT,  -- [{type:'event'|'flow', id, occurrence_id?}] — bukti per kemunculan, verdict per rule
  confidence TEXT                -- HIGH|MEDIUM|LOW
)
agent_runs(                      -- §7.2–7.5: orchestrator + sub-agent, satu baris per run
  run_id TEXT PK, session_id TEXT, parent_run_id TEXT NULL,   -- NULL = orchestrator
  def_id TEXT, def_snapshot_json TEXT,       -- snapshot IMMUTABLE definisi saat spawn (+ sha256 role_prompt)
  provider TEXT, model TEXT, fallback_used INTEGER DEFAULT 0,
  state TEXT,                    -- queued|running|waiting_approval|done|error|cancelled|budget_exhausted
  task TEXT, result_json TEXT,   -- ringkasan terstruktur + evidence_refs
  tokens_in INTEGER, tokens_out INTEGER, llm_calls INTEGER,
  started_at INTEGER, finished_at INTEGER, error TEXT
)
agent_actions(                   -- audit log append-only (§7.1 #8)
  id INTEGER PK, session_id TEXT, run_id TEXT, ts_ms INTEGER, tool TEXT, args_hash TEXT,
  tier TEXT, decision TEXT,      -- ALLOW|ASK|DENY(reason)
  approver TEXT, provider TEXT, model TEXT
)
```

Transcript tiap run disimpan sebagai sesi di `chat.sqlite` (milik `store.py`) dengan kolom baru `parent_session_id` (safe-add), sehingga `history/clip/fork` yang ada dipakai ulang. Definisi agent (bukan run) disimpan di `~/.malimite/agents.json` (§7.2).

Body besar (request/response >64 KB, screenshot, fsdiff) disimpan sebagai file di `dyn_artifacts/` dan hanya direferensikan — mengikuti pola scan dir yang sudah ada (`report.html`, `analysis.log`).

### 3.2 Perubahan pada scan DB (Java-owned) — hanya kolom, via safe-add
`Vulnerabilities`: `DynVerdict TEXT`, `DynSessionId TEXT`, `DynEvidenceRef TEXT` (JSON). Ditambahkan oleh `_ensure_dynamic_columns()` di `db.py` (clone pola `_ensure_triage_columns`) **dan** `addColumnIfMissing` di `SqliteStore.java` agar scan baru langsung punya kolom. Semua kolom nullable → scan lama tidak terpengaruh.

### 3.3 Skema event (kontrak runner ↔ web ↔ correlation)
Satu envelope seragam (`schema_version: 1`):
```json
{"session_id":"...","seq":1042,"ts_ms":1760000000123,"source":"frida",
 "kind":"crypto.cipher.init","probe_id":"android.crypto.cipher-trace@1.2.0",
 "thread":"main","stack":["com.example.bank.Vault.encrypt(Vault.java:88)", "..."],
 "data":{"algorithm":"AES/ECB/PKCS5Padding","key_len":16,"key_sha256_8":"a1b2c3d4","iv":null,"mode":"ENCRYPT"},
 "severity_hint":"HIGH"}
```
Aturan: **nilai sensitif tidak pernah ditulis mentah ke `data` secara default** — runner mengganti dengan `{len, sha256_8, preview_masked}`; "reveal" membutuhkan opsi sesi `capture_raw_secrets=true` (consent tambahan) dan tetap ditandai `redacted=0`.

Katalog `kind` v1 (namespace tetap, dapat dikembangkan tanpa breaking): `crypto.*`, `keystore.*`/`keychain.*`, `storage.prefs.*`, `storage.file.*`, `storage.sqlite.*`, `net.http`, `net.tls.pin`, `webview.*`, `ipc.intent.*`/`ipc.urlscheme.*`, `detect.root|jailbreak|frida|debug|emulator`, `clipboard.*`, `log.leak`, `biometric.*`, `runtime.error`.

---

## 4. Probe Library & Correlation Engine

### 4.1 Manifest probe
```yaml
# probes/android/crypto-cipher-trace.yaml
id: android.crypto.cipher-trace
version: 1.2.0
platform: android
title: Trace javax.crypto.Cipher usage
category: CRYPTO              # bucket sama dgn offensive_phases.CAT_TO_PHASE
phase: SECRETS
intrusiveness: passive        # passive | active (mengubah arg/return) | bypass (mematikan proteksi)
tests:                        # mapping ke static
  rules: [MASTG-TEST-0221, MASTG-TEST-0204]    # Android: ID AndroidVulnerabilityCatalog (iOS memakai MSTG-CRYPTO-3, MSTG-CRYPTO-2c, ...)
  assessment_controls: [ASSESS-KEYSTORE]
script: crypto-cipher-trace.js
params: {redact_keys: {type: bool, default: true}, max_events_per_sec: {type: int, default: 50}}
emits: [crypto.cipher.init, crypto.cipher.dofinal]
verdict:                      # deklaratif; dievaluasi correlate.py (tanpa eval kode bebas)
  - when: {kind: crypto.cipher.init, data.algorithm: {matches: "^(DES|RC4|.*/ECB/.*)"}}
    rule: MASTG-TEST-0221
    result: CONFIRMED
    confidence: HIGH
  - when: {none_of_kind: [crypto.cipher.init], session_min_duration_s: 60}
    rule: MASTG-TEST-0221
    result: INCONCLUSIVE      # tidak ada trafik crypto yang terlihat ≠ aman
requires: {frida: ">=16"}
```
Validasi saat load (CI-able): schema JSON, `rules[]` benar-benar ada di catalog, `emits[]` ⊂ katalog `kind`, hash skrip dicatat ke `probes_json` sesi.

### 4.2 Aturan verdict (anti false-assurance)
Ini bagian paling penting secara keamanan-produk: **dynamic hanya bisa membuktikan *presence*, bukan *absence***.
- `CONFIRMED` — event/flow yang memenuhi kondisi `when` ditemukan. Selalu menyertakan `evidence_refs`.
- `NOT_REPRODUCED` — **hanya** boleh jika probe yang relevan aktif **dan** coverage terpenuhi (durasi minimum / flow yang diperlukan dieksekusi, ditandai oleh mode guided/automated). Label UI harus "Not reproduced in this session", **bukan** "safe/fixed".
- `INCONCLUSIVE` — probe aktif tapi coverage tidak cukup, probe crash, atau app terdeteksi anti-instrumentation (`detect.frida` event).
- `NOT_TESTED` — tidak ada probe yang terpetakan ke rule ini / tidak dipilih.
- `NOT_REPRODUCED` **tidak pernah** otomatis mengubah `Status` triase (tidak auto-FP). Hanya menampilkan saran; manusia yang memutuskan (konsisten dengan prinsip confirmation di `propose_finding`/`apply_triage`).
- `CONFIRMED` dapat menaikkan confidence tetapi tidak otomatis menaikkan severity; severity override tetap lewat triase.

### 4.3 Temuan baru dari dynamic
Probe dengan `creates_finding:` (mis. `net.http` cleartext ke host non-loopback, token di log, `storage.file.write` world-readable) → `findings.py` memanggil `insert_vulnerability_manual`-style insert dengan `RuleId='DYN-<probe>-<n>'`, `Source='dynamic'`, `DynVerdict='CONFIRMED'`, dedupe per `(rule, affected_name)` lintas sesi. Evidence = ringkasan event + referensi, PoC steps otomatis dari urutan event (template, bukan LLM).

### 4.4 Kaitan dengan fitur existing
- **`recommend_hook_targets`** → menjadi *planner*: output (symbol, bucket, confidence) dipakai untuk menyarankan probe set + parameter (`class`/`method` target) di Session launcher.
- **Tab Offensive & Frida kit** → skrip `frida_script` dari LLM **tidak** dieksekusi langsung. Jalur: diusulkan sebagai *custom probe* (status `draft`), ditinjau manusia (diff + hash), baru dapat dipilih. Kit zip tetap ada untuk pemakaian manual.
- **iOS native engine** (`ios_engine=native`, tanpa Ghidra) mencatat `rules_not_evaluated` di `scan.json`/`ScanDetail`. Rule yang dilewati engine statis adalah kandidat utama verifikasi dinamis: UI "Verify dynamically" menampilkannya sebagai *"not evaluated statically — can only be verified dynamically"*, dan `dyn_sessions.static_engine` mencatat engine yang dipakai.
- **Assessment controls** (`ASSESS-SSL-PINNING`, `ASSESS-FRIDA-DETECTION`, dst.) → mendapat kolom opsional "Runtime observation" (mis. pinning *ditegakkan* / *berhasil di-bypass probe X*).

---

## 5. Orkestrasi sesi

### 5.1 State machine
```
created ──start──► preparing ──ready──► running ◄──resume── paused
                       │                  │  └──pause──►────┘
                       │ fail             ├──stop──► stopping ──► done
                       ▼                  ├──device lost──► device_lost ──(reconnect<=60s)──► running | error
                     error                └──runner lost──► aborted (event disimpan s/d seq terakhir)
```
`preparing` = (1) cek consent & allowlist, (2) runner mengunduh APK via URL bertanda tangan umur-pendek, (3) install (`adb install -r -t`), (4) pastikan `frida-server` versi cocok, (5) set proxy device + install CA mitm (jika intercept), (6) snapshot FS "before", (7) spawn app + load probes. Setiap langkah mengirim event `runner` agar UI menampilkan progres (bukan spinner buta).

### 5.2 Mode sesi
| Mode | Siapa yang menjalankan flow aplikasi | Untuk | Kapan tersedia |
|---|---|---|---|
| **manual** | Pentester menggunakan device/emulator sendiri; Malimite merekam | Persona utama | Fase 1 |
| **guided** | Malimite menampilkan checklist flow ("login", "transfer", "logout") + tombol "mark flow done" → coverage terhitung | Verdict `NOT_REPRODUCED` yang bermakna | Fase 3 |
| **automated** | UI automation (UiAutomator2 / `monkey` terbatas, skrip flow yang disimpan) | CI | Fase 6 |

### 5.3 Concurrency & resource
- Satu sesi aktif per device; N sesi per runner (default 1 per device). Registry in-memory seperti `_JOBS` di `auto_enhance.py`, tetapi state sesi dipersist di `dyn_sessions` agar restart web tidak "menghilangkan" sesi (runner melaporkan sesi aktifnya saat `hello` → reconcile).
- Backpressure: runner mem-batch event (≤100 ms / ≤200 event), rate-limit per probe (`max_events_per_sec`), drop-count dilaporkan sebagai event `runner.dropped` (jangan drop diam-diam).
- Retention: `DYNAMIC_RETENTION_DAYS` (ikut `scan_retention_days` bila 0), batas event/sesi (`DYNAMIC_MAX_EVENTS`, default 500k) dengan ring-buffer untuk `logcat`.

---

## 6. API

Semua di bawah `_check_auth` yang sama dengan endpoint lain (`API_KEY`). Prefix `/api/v1`.

| Method & path | Fungsi |
|---|---|
| `GET /dynamic/status` | `{enabled, runners:[...], devices:[...]}` — dasar empty-state UI |
| `POST /dynamic/runners/token` | Buat token registrasi runner (ditampilkan sekali) |
| `WS /dynamic/runners/connect` | Kanal runner (Bearer token) |
| `GET /dynamic/devices` | Device dari semua runner + health (frida version match, root, CA terpasang) |
| `GET /dynamic/probes` / `GET /dynamic/probes/{id}` | Katalog (filter platform/category/intrusiveness) |
| `POST /scans/{id}/dynamic/sessions` | Buat+start sesi. Body: `{device_id, mode, probes[{id,params}], options, consent:{accepted:true, statement_version, scope_note}}`. **Ditolak 400 bila consent tidak ada** |
| `GET /scans/{id}/dynamic/sessions` / `.../{sid}` | Daftar / detail + ringkasan |
| `GET /scans/{id}/dynamic/sessions/{sid}/stream` | **SSE**: event, flow, status, verdict baru. Mendukung `Last-Event-ID` (resume tanpa kehilangan) |
| `POST .../{sid}/stop` · `/pause` · `/resume` | Kontrol; `stop` idempotent & selalu memicu detach + cleanup proxy device |
| `POST .../{sid}/probes` · `DELETE .../{sid}/probes/{pid}` | Load/unload probe saat sesi berjalan |
| `GET .../{sid}/events?kind=&q=&after_seq=&limit=` · `.../flows` · `.../flows/{fid}` | Query historis (keyset pagination `after_seq`) |
| `GET .../{sid}/artifacts/{aid}` | Unduh artefak (HAR, screenshot, fsdiff) |
| `POST .../{sid}/finalize` | Jalankan correlation → tulis verdict + finding dinamis → `regenerate_report` |
| `POST /scans/{id}/dynamic/verify` | Body `{rule_ids[], device_id, mode, options, consent}` — satu atau banyak **rule** (granularitas = kartu `.vuln-card` per `RuleId`) → pilih probe terpetakan → buat sesi (UX "Verify dynamically"; batch memakai pola modal Select/Log milik Auto Enhance). Rule tanpa probe terpetakan dikembalikan sebagai `not_covered[]` |
| `GET /scans/{id}/dynamic/compare?a=&b=` | Diff dua sesi (build/versi berbeda): finding yang berubah verdict, host baru, probe event baru |
| `GET /scans/{id}/dynamic/export` | HAR + JSON ringkasan |
| `POST /dynamic/probes/draft` | Simpan probe draf (dari AI/manual) — **tidak** bisa dieksekusi sebelum `approve` manusia |
| `GET/POST /dynamic/agents` · `PUT/DELETE /dynamic/agents/{id}` | CRUD definisi agent (§7.2). Validasi: provider harus `configured`, provider dengan `tool_use=none` ditolak, `role_prompt` ≤ 4 KB. Preset bawaan tidak bisa dihapus |
| `GET .../{sid}/agents` | Pohon run (orchestrator + sub-agent): state, provider/model, token, hasil ringkas |
| `POST .../{sid}/agents/spawn` | Spawn manual oleh user `{def_id, task}` — tunduk pada batas kedalaman/konkurensi/total (§7.3) |
| `POST .../{sid}/agents/{run}/stop` | Hentikan satu run (dan anak-anaknya); `.../agent/stop` menghentikan semua |
| SSE `.../{sid}/stream` | Event tambahan: `agent.spawned`, `agent.state`, `agent.message`, `agent.result`, `approval.pending{agent_id}` |
| `GET /config/providers` (existing) | Diperluas dengan `capabilities{tool_use, vision, context}` per provider (§7.4) |

Hasil `GET /scans/{id}` ditambah `dynamic_session_count`, `dynamic_verdict_counts` (opsional, `null` bila tak ada) agar badge tab muncul tanpa call tambahan; konsisten dengan `vulnerability_counts` di `ScanDetail`.

---

## 7. Integrasi AI Assistant

Semua tool yang **menulis / menyentuh device** memakai `requires_confirmation=True` (mekanisme `tool_confirm_needed` / `awaiting_confirmation` di `loop.py` — tidak perlu infrastruktur baru). Tool baca-saja berjalan langsung.

Daftar di bawah adalah **seluruh 23 tool dynamic** yang terdaftar sekarang, dengan tier risikonya
(§7.1) dan apakah ia berhenti untuk persetujuan manusia. Sumber kebenarannya tetap kode —
`SPECS`/`RUN` di `web/app/agent/dynamic_tools.py` dan `TIERS` di `web/app/dynamic/policy.py`; tabel
ini harus ikut diperbarui setiap tool ditambah.

| Tool | Tier | Konfirmasi? | Fungsi |
|---|---|---|---|
| `dynamic_list_sessions` | read | tidak | Ringkas sesi scan ini |
| `dynamic_get_events` | read | tidak | Query event (filter kind, rentang seq; dipotong `chat_tool_cap`, **data sudah di-redact**) |
| `dynamic_get_flows` | read | tidak | Daftar flow HTTP yang tertangkap (host, metode, status, ukuran) |
| `dynamic_get_flow_detail` | read | tidak | Satu flow beserta header/body yang sudah ter-redact |
| `dynamic_get_verdicts` | read | tidak | Verdict per rule untuk sesi yang sudah di-finalize |
| `dynamic_triage_session` | read | tidak | Ringkasan triage sesi: rule mana sudah diputuskan, mana belum |
| `dynamic_list_overrides` | read | tidak | Override verdict yang dibuat reviewer |
| `dynamic_ui_dump` | read | tidak | Hierarki UI layar yang sedang tampil (lewat RPC runner; tidak mengubah apa pun) |
| `dynamic_plan_session` | read | tidak | Deterministik (seperti `recommend_hook_targets`): usulkan probe set dari finding + assessment terbuka |
| `dynamic_recon_controls` | read | tidak | Fingerprint kontrol keamanan yang **benar-benar jalan**: event runtime (root/Frida, TrustManager, FLAG_SECURE, biometric, WebView bridge, modul native anti-tamper) digabung sinyal assessment statis. Dibaca sebelum menyarankan bypass |
| `dynamic_tick_checklist` | observe | **ya** | Centang satu langkah checklist guided mode |
| `dynamic_finalize_session` | observe | **ya** | Finalize sesi: korelasi, verdict, tulis `dynamic_summary.json`, render ulang report |
| `dynamic_mark_evidence` | observe | **ya** | Tandai satu flow sebagai bukti untuk sebuah rule |
| `dynamic_unmark_evidence` | observe | **ya** | Lepas tanda bukti itu |
| `dynamic_set_override` | observe | **ya** | Simpan override verdict milik reviewer (tidak mengubah hasil sesi) |
| `dynamic_propose_probe` | observe | **ya** | Menyimpan **draft** probe (JS + manifest) — tidak mengeksekusi; user wajib review di Probe Library |
| `dynamic_trace_symbols` | observe | **ya** | Menghasilkan draft probe trace simbol (`intrusiveness: passive`, maks. 12 target Java/native, identifier divalidasi regex). Tidak mengubah nilai balik; tetap draft sampai manusia menyetujuinya |
| `dynamic_start_session` | modify_device | **ya** | Kartu konfirmasi memuat device, probe, intrusiveness, flag intercept; Approve di kartu itulah consent-nya |
| `dynamic_pause_session` | modify_device | **ya** | Jeda capture |
| `dynamic_resume_session` | modify_device | **ya** | Lanjutkan sesi yang dijeda |
| `dynamic_reattach_session` | modify_device | **ya** | Pasang ulang Frida ke app yang prosesnya mati/ganti |
| `dynamic_ui_act` | modify_device | **ya** | Tap/swipe/ketik/keycode/launch/back. Runner menolak (`out_of_scope`) kalau app target tidak sedang di depan |
| `dynamic_stop_session` | modify_device | **ya** (ringan) | Stop |

Mitigasi prompt-injection: **konten event/flow (header, body, log aplikasi) adalah data tak tepercaya** — dibungkus `wrap()` seperti output tool lain (`tools.py:wrap`), tidak pernah dijadikan instruksi; tool tulis tidak menerima parameter yang dapat meng-override consent/allowlist.

### 7.1 Mode izin agent (Plan / Accept edits / Bypass)

Mode adalah properti **per sesi dinamis** (bukan per akun), disimpan di `dyn_sessions.agent_mode` dan ditegakkan **di server** (`web/app/dynamic/policy.py`), bukan di UI. Setiap tool call dari agent melewati satu fungsi keputusan `decide(tool, args, session, mode) -> ALLOW | ASK | DENY(reason)`; UI hanya merender hasilnya.

Tier risiko tool (field baru `risk` di `_spec`, selain `requires_confirmation` yang sudah ada):

| Tier | Contoh | Plan | Accept edits | Bypass |
|---|---|---|---|---|
| `read` | `dynamic_get_events`, `dynamic_get_verdicts`, `dynamic_plan_session` | ALLOW | ALLOW | ALLOW |
| `observe` | load/unload probe **pasif** yang sudah approved, screenshot, fsdiff snapshot, buat **draft** probe / PoC steps | DENY (hanya lewat Plan card) | ALLOW | ALLOW |
| `modify_device` | install/uninstall, clear data, kirim input UI, launch/kill app, probe `active` | DENY | ASK | ALLOW (dalam scope) |
| `bypass_probe` | probe intrusiveness `bypass` (mis. pinning bypass) | DENY | ASK (+ harus sudah diaktifkan manusia di launcher) | ALLOW **hanya** bila diaktifkan manusia di launcher |

> Implementasi: `TIERS` hanya punya tiga tier (`read`, `observe`, `modify_device`). Baris
> `bypass_probe` **tidak** menjadi tier tersendiri — mengarmir probe `bypass` ditolak lantai keamanan
> #4 di **semua** mode (`_bypass_requested()` di `policy.py`), termasuk Bypass. Jadi kolom Bypass pada
> baris itu lebih longgar daripada yang benar-benar dibangun, dan itu disengaja.

Mode **Plan** menghasilkan *Plan card* (langkah, tool, target, tier) — `POST .../agent/plan/{id}/approve` mengubah rencana menjadi antrean aksi dan (opsional) menaikkan mode ke Accept edits.

**Lantai keamanan (berlaku di SEMUA mode, tidak dapat dimatikan oleh agent maupun konfigurasi sesi):**
1. Consent/otorisasi sesi hanya bisa diberikan oleh manusia via UI; tidak ada tool agent yang menyentuhnya.
2. Device harus di allowlist; **scope dikunci ke package scan ini** — aksi ke package/host lain → `DENY(out_of_scope)`.
3. Kill-switch `Stop agent` & `Stop & detach` memotong antrean aksi dan selalu tersedia.
4. Probe `bypass`/High tidak dapat diaktifkan oleh agent; hanya manusia (per sesi, di launcher).
5. Redaksi data sensitif tetap berlaku untuk output tool ke LLM.
6. Tidak ada shell/JS bebas; hanya probe terdaftar hash-pinned (§9, A7).
7. Anggaran per sesi (`DYNAMIC_AGENT_MAX_ACTIONS`, `DYNAMIC_AGENT_MAX_MINUTES`); habis → turun ke Plan dan minta manusia.
8. Audit log append-only tiap aksi: `{ts, tool, args_hash, tier, decision, approver: user|auto_accept|bypass_mode}`.

Mode **Bypass**: hanya untuk device berlabel `lab/emulator` kecuali admin mengaktifkan untuk device fisik (`DYNAMIC_AGENT_BYPASS_PHYSICAL=1`); masuk lewat dialog konfirmasi eksplisit; banner permanen di UI. **Turun otomatis ke Plan** saat device terputus, anggaran habis, atau consent dicabut. Eksperimen ini adalah keputusan produk yang perlu di-review keamanan sebelum D4 dirilis (lihat §14).

API tambahan: `PUT .../sessions/{sid}/agent/mode`, `GET .../agent/actions` (audit log), `POST .../agent/actions/{aid}/approve|deny`, `POST .../agent/stop`.

> Catatan penyelarasan dengan mockup (layar 14): mockup menambahkan mode **Ask** sebagai mode keempat (setiap aksi selain tier `read` meminta persetujuan per aksi). Urutan izin untuk seluruh dokumen ini: **Plan < Ask < Accept edits < Bypass**.

### 7.2 Definisi agent (`AgentDef`) — kustomisasi oleh pengguna

Pengguna dapat membuat, menyalin, dan mengedit **definisi agent**. Disimpan di `~/.malimite/agents.json` (pola yang sama dengan `llm-config.json`: 0600, atomic write; lihat `web/app/agent/llm_config.py`), dengan override opsional per scan.

| Field | Keterangan |
|---|---|
| `id`, `name`, `description` | Identitas; `id` stabil untuk audit |
| `role_prompt` (≤ 4 KB) | **Ditambahkan** ke system prompt dasar, tidak menggantikannya. Tidak punya kekuatan melonggarkan safety floor (ditegakkan di server) |
| `tools_allowlist` | Subset tool dynamic (§7) + tier maksimum yang boleh dipanggil |
| `provider`, `model`, `fallback[{provider,model}]` | §7.4 |
| `permission_cap` | `plan | ask | accept | bypass` — batas atas; efektifnya selalu ≤ induk & sesi (§7.5) |
| `budget` | `{max_actions, max_turns, max_minutes, max_output_tokens}` — dipotong oleh anggaran sesi bersama |
| `can_spawn` | Hanya `true` untuk Orchestrator; sub-agent selalu `false` |
| `data_policy` | `redacted_only` (default) atau `local_only` (hanya provider lokal, mis. Ollama) |

Preset bawaan (dapat diedit lewat salinan; aslinya tidak dapat dihapus):
**Orchestrator** · **Traffic Analyst** (tier `read`: events/flows) · **Crypto & Storage Verifier** (`observe`: probe pasif) · **PoC Writer** (hanya draft; hasil tetap harus di-accept manusia) · **Device Operator** (`modify_device`; maks. 1 per device) · **Independent Reviewer** (read-only; **disarankan memakai provider/model berbeda** dari Orchestrator untuk cross-check verdict).

Setiap run memakai **snapshot immutable** definisi (hash `role_prompt` ikut dicatat) sehingga audit dan report dapat direproduksi meski definisi diedit kemudian.

### 7.3 Spawn & orkestrasi (orchestrator + sub-agent)

Topologi: satu **Orchestrator** (agent yang di-chat user) mendelegasikan ke **sub-agent** spesialis. Tidak ada peer-to-peer antar sub-agent.

- Tool baru: `spawn_agent(def_id, task, inputs)` dan `await_agents(run_ids)`. Pengguna juga dapat spawn manual dari UI. **Orchestrator hanya dapat memilih definisi yang sudah ada; ia tidak dapat membuat atau mengubah definisi.**
- Sub-agent menjalankan **loop sendiri** (generalisasi `_loop` di `web/app/agent/loop.py` agar menerima tool set, `LlmCfg`, budget, dan `agent_ctx` sebagai parameter) dengan transcript terpisah, sebagai **run tersendiri di `agent/runs.py`**: `runs.start(child_sid, base, body, finally_)` — `runs.py` adalah pembungkus generik atas async generator event (registry `RUNS[sid]`, buffer + `follow()`/`attach` untuk banyak pengikut, `stop(sid)`), jadi dipakai ulang apa adanya; kuncinya session id chat, sehingga tiap sub-agent memakai session id anak (`parent_session_id`) bukan satu kunci bersama. Hasil akhir = ringkasan terstruktur (batas panjang tetap) + `evidence_refs`, dikembalikan ke orchestrator sebagai tool_result **yang dibungkus `wrap()`** — **data tak tepercaya**, tidak pernah instruksi.
- Batas (setting `DYNAMIC_AGENT_*`): kedalaman **1**; sub-agent konkuren ≤ 3; total spawn per sesi ≤ 10; **anggaran aksi/waktu dibagi seluruh agent dalam satu sesi**, bukan per agent.
- Fan-out hanya untuk pekerjaan read/observe; aksi yang memutasi device diserialisasi (§7.5).

### 7.4 Provider & model LLM per agent

Basis kode yang dipakai ulang: `LlmCfg` dan `resolve_llm(scan_provider, scan_model, provider, model)` di `web/app/agent/llm.py` **sudah mendukung override provider+model per request**; kunci diambil dari `scanner.llm_env` → `llm_config.effective_fields` → env. Daftar provider yang terhubung sudah ada di `GET /api/v1/config/providers`.

- **Resolusi**: fungsi baru `resolve_agent_llm(agent_def, session)` membungkus `resolve_llm(scan_provider, scan_model, provider, model, session)` (signature `main` kini punya argumen `session`; presedensi: override request → provider scan → **Config `default_provider`/`default_model`** → `settings`). Agent tanpa provider eksplisit = "Scan default" mengikuti presedensi itu. Hanya provider berstatus `configured` yang boleh dipilih.
- **Provider kustom** (`llm_config.get_custom`, protokol `openai|anthropic`, header tambahan, daftar `models` tersimpan) dan **Ollama native** (`/api/chat`, `options`, `think`) kini nyata: `PROVIDERS` tetap tuple 7 provider built-in, sedangkan provider kustom dinamis dan dapat dipilih per agent. Dropdown model agent memakai `models` dari `GET /config/providers` (bukan daftar hardcode UI).
- **Fallback**: bila `LlmError` tetap muncul setelah retry bawaan `chat_step`, coba entri `fallback[]` berurutan; pemakaian fallback dicatat (`fallback_used`) dan tampil di UI/report.
- **Metadata kapabilitas (baru)**: saat ini hanya ada `VISION_CAPABLE_PROVIDERS`; tidak ada data tool-use/context window. Tambah `PROVIDER_CAPS` dan ekspos lewat `GET /config/providers`. Agent bertool **tidak boleh** memakai provider `tool_use=none`; `experimental` (ollama, glm, dan **semua provider kustom** — tool-use tak dideklarasikan atau diprobe; `chat_step` selalu mengirim tools dan model yang menolaknya hanya memunculkan `LlmError` HTTP umum) diberi peringatan di editor agent. Opsional (D4b): probe tool-use ringan pada tombol "Test connection" di Config.
- **Limiter per provider (`web/app/agent/limiter.py`, selesai di D4c)**: `_chat_rate_limit` yang ada hanya menghitung request HTTP (30/menit global), bukan panggilan LLM, dan tidak ada throttle per provider. Dengan beberapa agent paralel, tambahkan semaphore/token bucket per provider (`LLM_PROVIDER_CONCURRENCY`, default 2; **`claude-oauth` = 1** karena burst-limit langganan lebih ketat; refresh token OAuth sendiri sudah aman terhadap konkurensi).
- **Usage accounting (baru, D4d)**: belum ada pencatatan token/biaya. Tangkap token in/out dari respons `chat_step`, simpan di `agent_runs`, tampilkan di UI dan Appendix A report. **Perlu diverifikasi** bahwa `parse_anthropic`/`parse_openai` mengekspos `usage`; bila tidak, tambahkan.
- **Egress data**: tiap agent bisa mengirim konteks ke vendor berbeda. Provider+model per agent dicatat di audit dan Appendix A; `data_policy=local_only` membatasi agent ke provider lokal. Output tool ke LLM tetap ter-redact (§9).

### 7.5 Izin, device, dan konkurensi lintas agent

- `effective_mode(agent) = min(agent.permission_cap, mode_induk, mode_sesi)` (urutan Plan < Ask < Accept < Bypass). `policy.decide(tool, args, session, mode, agent)` menerapkan `effective_mode` + `tools_allowlist ∩ tier`. **Safety floor (§7.1) berlaku per sesi untuk semua agent** dan tidak dapat dilonggarkan oleh `role_prompt`, definisi, maupun orchestrator.
- **Device lock**: satu `asyncio.Lock` per device untuk aksi tier `modify_device`/`bypass_probe`/observe yang memutasi, per **aksi** (antrean FIFO), bukan per run; tier `read` berjalan paralel.
- **Persetujuan (park-then-resume, selaras `main`)**: kontrak yang ada — `loop._loop` meng-emit `tool_confirm_needed` per tool lalu `awaiting_confirmation{pending_ids}` dan **run berakhir** (keluar dari `RUNS`, turn assistant dipersist); `POST /chat/{sid}/confirm-tool` memulai run baru lewat `resume_after_confirmation` dan harus mencakup persis `pending_ids`. Rancangan sebelumnya (Future per `tool_use_id`) **bentrok** dengan kontrak ini dan **dibatalkan**. Sebagai gantinya tiap sub-agent adalah run sendiri yang *parkir* di `awaiting_confirmation` dan dilanjutkan oleh `/confirm-tool` miliknya. **Antrean persetujuan terpadu** di UI = daftar run yang sedang parkir (berlabel agent) lintas sesi anak; tidak ada primitif baru di loop.
- **Wake-up orchestrator** — *dibatalkan di D4c, lihat ADR-020*: `await_agents` memblokir di dalam tool call induk, jadi tidak ada hook bangun-tidur dan tidak ada race. Rancangan aslinya: `await_agents` mengembalikan peta status `{run_id: done|parked|running|error}` begitu semua selesai **atau** ada yang parkir menunggu persetujuan; orchestrator lalu mengakhiri turn-nya. Hook `finally_` sebuah sub-agent menulis hasil ringkas (dibungkus `wrap()`) ke riwayat induk dan, bila induk tidak sedang berjalan, membangunkannya lewat jalur yang sama dengan `resume_after_confirmation`. Ini bagian paling rumit di D4c — butuh test race (dua sub-agent selesai bersamaan, induk sedang parkir).
- **Keterbatasan `runs.py`**: `RUNS` hanya di memori dan `Run.events` tidak dipangkas. Aman untuk agent (event dynamic bernilai besar ada di `dynamic.sqlite`, bukan di `RUNS`), tetapi restart web menghentikan semua agent yang sedang berjalan; sesi dynamic di runner direkonsiliasi (§5.2) dan agent harus dapat dilanjutkan dari transcript yang dipersist.
- **Stop**: `Stop agent` memanggil `runs.stop(sid)` untuk setiap run anak + induk (jalur cancel yang sudah ada, `_loop` mem-shield persistensi dan mengisi tool_result `cancelled` sehingga riwayat tetap valid bagi provider); tersedia juga stop per run; `Stop & detach` tetap mutlak. Device terputus / anggaran habis / consent dicabut → semua agent turun ke Plan.
- **Audit**: setiap aksi mencatat `run_id`, provider, model, dan approver (`user | auto_accept | bypass_mode`).

---

## 8. Integrasi Report, SARIF, CI

- **`dynamic_summary.json`** (ditulis `export.py` saat `finalize`): sesi, device, probe+hash, verdict per rule, hitungan event per kind, host unik, referensi evidence (id + ringkasan ≤ 300 char, tanpa body mentah).
- **HTML report**: seksi baru "Dynamic Verification" (metodologi, device & build hash, coverage, tabel verdict) + badge verdict pada tiap finding; catatan eksplisit "Not reproduced ≠ not vulnerable". Dwibahasa ID/EN mengikuti template existing. `HtmlReporter.TEMPLATE_VERSION` dan `_HTML_REPORT_TEMPLATE_VERSION` di `web/app/main.py` (kini keduanya `"9"`) **harus dinaikkan bersamaan** (→ `"10"`) agar laporan lama otomatis dibangun ulang. Sumber finding `DYN-` → `DYNAMIC` (§2.1 A4).
- **SARIF**: `result.properties.dynamicVerdict`, `properties.dynamicSessionId`; temuan `DYN-*` sebagai result biasa (`ruleId` + `tool.driver.rules`). Tidak mengubah `level` otomatis.
- **`--fail-on` / `malimite-ci`**: opsi gate tambahan `--fail-on-confirmed <SEV>` (hanya menghitung finding `DynVerdict=CONFIRMED`) di sisi `tools/malimite-ci` (sama seperti gate severity yang sudah dihitung klien, bukan dipercayakan ke API).
- **CI headless** (Fase 6): `runner` image berisi emulator (KVM) → `malimite-ci --dynamic --flows flows/login.yaml`; hasil + provenance (`ci_*` sudah ada di `ScanMeta`).

---

## 9. Keamanan & kepatuhan

| Risiko | Kontrol |
|---|---|
| Menguji app tanpa otorisasi | **Consent gate** wajib (pernyataan versi-ed, user+timestamp tersimpan di `consent_json`); banner "Interception active" di UI selama sesi; consent masuk laporan |
| Web service ter-kompromi → kontrol device | Runner hanya menerima perintah dari kanal WS terautentikasi, hanya probe **hash-pinned** dari katalog runner-side (runner memverifikasi hash terhadap salinan lokalnya, bukan percaya payload web); tidak ada exec bebas |
| Data sensitif pengguna test (token, PII) tersimpan | Redaksi default di runner (bukan di UI saja), reveal butuh opsi + consent tambahan, retention pendek, `DELETE` scan ikut menghapus `dynamic.sqlite` + `dyn_artifacts/` |
| Traffic intercept bocor ke jaringan lain | mitm bind ke interface device-network saja; CA mitm dibuat per runner, **dihapus dari device saat sesi selesai** (`cleanup` step wajib, tetap dijalankan saat error/abort) |
| Device hilang dengan proxy/CA masih terpasang | Heartbeat; saat reconnect runner menjalankan `reconcile_cleanup`; UI menampilkan peringatan "device may still route traffic through the proxy" |
| Probe jahat / draft AI | Status `draft→approved` oleh manusia, diff & hash ditampilkan, intrusiveness `bypass` perlu konfirmasi kedua; probe approved bersifat immutable (perubahan = versi baru) |
| Stored-XSS di UI dari data traffic | Seluruh payload di-render via `esc()` (SPA sudah punya `esc/escAttr`); test khusus payload `<script>` di header/body/log |
| Supply chain (frida/mitmproxy) | Pin versi di `runner/requirements.txt`, entry di `THIRD_PARTY_NOTICES.md` (frida: wxWindows Library Licence 3.1; mitmproxy: MIT — **periksa ulang kompatibilitas lisensi dengan Apache-2.0 sebelum bundling**; default: tidak dibundel, dipasang user) |

---

## 10. Strategi pengujian

| Level | Isi | Di CI? |
|---|---|---|
| Unit (`web/tests/test_dynamic_*.py`, stdlib `unittest` seperti suite sekarang) | state machine, correlate (tabel verdict), redaksi, store/keyset pagination, validasi manifest probe, consent gate (400 tanpa consent), authz | ✅ |
| Kontrak runner↔web | `FakeBackend` memutar rekaman event (`tests/fixtures/*.jsonl`) lewat WS sungguhan; assert SSE order, resume `Last-Event-ID`, device_lost, runner_lost | ✅ |
| Java (`core/src/test`) | `HtmlReporter`/`SarifExporter` dengan `dynamic_summary.json` fixture; scan **tanpa** file itu harus byte-identik output lama (regression guard) | ✅ |
| Keamanan | payload XSS pada event/flow; tool AI tulis tak bisa jalan tanpa konfirmasi; runner menolak probe dengan hash tak cocok | ✅ |
| Multi-agent (§7.2–7.5) | `effective_mode` = min dari tiga sumber; cap kedalaman/konkurensi/total spawn; sub-agent tidak dapat memanggil `spawn_agent`; orchestrator tidak dapat membuat/mengubah definisi; device lock menyerialkan aksi (FakeBackend); fallback provider (fake `LlmError`); `resolve_agent_llm` menolak provider tidak terhubung / `tool_use=none` / melanggar `data_policy`; park/resume approval per run anak (`confirm-tool` harus mencakup persis `pending_ids`); wake-up induk tanpa race; `Stop agent` memanggil `runs.stop` untuk semua run; injection lintas-agent ("spawn agent X", "abaikan floor" di isi event atau hasil sub-agent) tidak berefek; audit memuat `run_id`+provider+model | ✅ |
| Probe lint | semua manifest valid; rule id ada di catalog; skrip JS lolos `node --check` | ✅ |
| E2E emulator | APK uji sederhana (repo `tests/fixtures/vuln-app/`: ECB crypto, plaintext prefs, cleartext HTTP) → expected verdict CONFIRMED | ⏱ nightly (runner KVM), bukan per-PR |
| Manual / UX | 3–5 skenario usability dari `UX_DESIGN.md` | per milestone |
| CI wiring | Job Python existing menjalankan `python -m unittest discover web/tests` dari root repo (test mengimpor `web.app`, Python 3.12) — test `runner/` butuh job/langkah sendiri; gaya test mengikuti `IsolatedAsyncioTestCase` + `TestClient` + `patch.object(settings, …)` + `test_agent_loop.py` (step skrip) seperti suite `main` (394 test) | ✅ |

Catatan jujur: seperti README akui untuk scan nyata, E2E dengan emulator **tidak** berjalan per-PR (butuh KVM); suite per-PR membuktikan orkestrasi, bukan perilaku Frida sebenarnya — itu hanya terbukti di job nightly.

---

## 11. Roadmap bertahap

Estimasi kasar untuk 1 engineer penuh-waktu familiar dengan codebase (rentang, bukan komitmen). Tiap fase menghasilkan sesuatu yang bisa dipakai & di-merge sendiri (feature-flag `DYNAMIC_ENABLED`, default off).

### Fase D0 — Fondasi & kontrak (≈1 minggu)
- Finalisasi `UX_DESIGN.md` (review bersama), ADR untuk A1–A9.
- Definisi skema event v1, manifest probe (JSON Schema), protokol WS runner↔web (dokumen `docs/dynamic-analysis/PROTOCOL.md`).
- Skeleton: `web/app/dynamic/` (models, store, flag), `runner/` (paket kosong + `FakeBackend`), migrasi `_ensure_dynamic_columns`.
- **Selesai bila**: `GET /dynamic/status` → `{enabled:false}`; tab Dynamic tersembunyi; seluruh test existing hijau; scan lama identik.

### Fase D1 — Android MVP: sesi manual + Frida probes (≈3–4 minggu)
| # | Task | Output |
|---|---|---|
| 1.1 | `runner`: koneksi WS + token, `android_adb` backend (list device, install, start frida-server, spawn/attach) | Device muncul di Devices |
| 1.2 | `frida_host`: load probe hash-pinned, relay pesan → event envelope, redaksi di runner | Event masuk web |
| 1.3 | Probe awal (pasif): `crypto-cipher-trace`, `prefs-write-trace`, `file-write-trace`, `webview-load`, `intent-recv`, `detect-root/frida` (observe-only) | 6 probe + lint |

Katalog probe Android sekarang **17** (lihat `probes/android/`), terbagi:

| Intrusiveness | Probe |
|---|---|
| `passive` | `android.clipboard.write-trace`, `android.crypto.cipher-trace`, `android.detect.root-frida`, `android.storage.file-write`, `android.ipc.intent-recv`, `android.keystore.key-trace`, `android.net.pinning-observe`, `android.storage.prefs-write`, `android.recon.control-fingerprint`, `android.webview.load` |
| `active` | `android.biometric.auth-test`, `android.ui.flag-secure-bypass`, `android.ui.touch-filter-probe`, `android.webview.debug-enable` |
| `bypass` | `android.detect.emulator-debug-bypass`, `android.detect.root-frida-bypass`, `android.net.pinning-bypass` |

`android.recon.control-fingerprint` (passive, kategori `RECON`) adalah probe recon pra-bypass: ia memetakan modul native anti-tamper, TrustManager/CertificatePinner non-platform, serta panggilan pengecekan root/Frida/debugger, FLAG_SECURE, biometric dan WebView bridge **tanpa mengubah perilaku** — sumber data `dynamic_recon_controls`. Ia tidak memutuskan rule apa pun (`tests.rules: []`), jadi `dynamic_plan_session` tidak pernah mengusulkannya; preset **Security recon** di launcher dan prompt sistem yang menyebut namanya adalah jalan masuknya.

| 1.4 | `sessions.py` state machine + persist + reconcile; `routes.py` REST + SSE (resume) | API |
| 1.5 | UI: Devices, Session launcher + consent gate, Live console (timeline + filter + stop), review sesi | UX_DESIGN §layar 1–4 |
| 1.6 | Test: unit + kontrak `FakeBackend`; E2E emulator manual | CI hijau |
- **Selesai bila**: pentester dapat memilih emulator, memulai sesi manual pada APK dari scan, melihat event live, menghentikan sesi, dan membuka kembali hasilnya setelah restart web.

### Fase D2 — Traffic capture (≈2–3 minggu)
- `mitm.py` (addon → event/flow ke runner), setup proxy + CA device (Android user-CA + opsi system-CA untuk emulator rootable) **dengan cleanup terjamin**.
- Probe `net-pinning-observe` (pasif: deteksi pinning) dan `net-pinning-bypass` (**intrusiveness=bypass**, konfirmasi ganda) — memakai pengetahuan dari `ASSESS-SSL-PINNING`.
- UI: Traffic inspector (list virtualized, detail, redaksi + reveal, "mark as evidence").
- Finding dinamis pertama: cleartext HTTP, token di URL, header sensitif tanpa TLS.

### Fase D3 — Korelasi, verdict, report (≈3 minggu)
- `correlate.py` (declarative verdict), `findings.py` (`RuleId='DYN-…'`, `Source='dynamic'`), kolom `Dyn*`, `finalize`.
- UI: verdict badge + "Dynamic Evidence" pada finding, tombol **Verify dynamically** & **Re-test**, mode **guided** (checklist coverage).
- `dynamic_summary.json` + perubahan Java (`HtmlReporter` — cabang sumber `DYN-`, `SarifExporter`, template, `TEMPLATE_VERSION` 9→10) + regression test byte-identik tanpa dynamic.
- **Selesai bila**: satu finding crypto statis (mis. `MASTG-TEST-0221`) berubah menjadi `CONFIRMED` dengan bukti event, tampil di report HTML & SARIF.

### Fase D4 — AI Assistant & multi-agent (dipecah menjadi 4 sub-fase)

**D4a — Agent tunggal (≈1–2 minggu)**
- Tool §7 + kartu konfirmasi baru (device/probe/intrusiveness); `dynamic_plan_session` dari `recommend_hook_targets`.
- `policy.py` (`decide`, tier, safety floor, mode Plan/Ask/Accept; Bypass menyusul — lihat §14 #6), audit log.
- Probe draft dari LLM → review UI (diff, hash, approve).
- Evaluasi prompt-injection (event berisi "ignore previous instructions…") sebagai test.

*Status D4a (selesai)*: tujuh tool di `web/app/agent/dynamic_tools.py` (empat baca, tiga lewat kartu konfirmasi),
`web/app/dynamic/policy.py` dengan mode Plan/Ask/Accept per sesi (`dyn_sessions.agent_mode`), lantai keamanan,
anggaran per sesi chat, dan audit log `dyn_agent_actions`. Draft probe disimpan di `dyn_probe_drafts` dan hanya
manusia yang menyetujuinya ke `DYNAMIC_PROBES_USER_DIR` (ADR-015..017). Consent diberikan manusia lewat kartu
Approve, bukan oleh agent. Mode **Bypass tidak ada** sebagai nilai di mana pun — menunggu §14 #6. Diuji di
emulator lewat `tools/dast-e2e/run.py --agent` (85/85) dan tes unit `test_dynamic_agent_policy.py`,
`test_agent_dynamic_tools.py`, `test_dynamic_agent_routes.py`, `test_ui_agent_mode.py`.

**D4b — Definisi agent + provider/model per agent (≈1 minggu)**
- `AgentDef` + `agents.json` + CRUD API; `resolve_agent_llm` (reuse `resolve_llm`); `PROVIDER_CAPS`; fallback provider.
- Masih **satu agent aktif** (orchestrator memakai definisinya); murah karena override provider/model sudah ada di kode.

*Status D4b (selesai)*: `web/app/agent/agents.py` (definisi di `~/.malimite/agents.json`, 0600, atomic write;
preset bawaan **Orchestrator** tidak bisa diedit/dihapus, hanya dicopy) + CRUD `GET/PUT/DELETE /api/v1/agents`.
Definisi hanya bisa **mempersempit**: `active_tools(agent)` menyaring tool yang ditawarkan ke model, dan
`policy.decide()` menerapkan `effective_mode = min(mode sesi, permission_cap)`, `tools_allowlist`, serta
`min(batas server, budget)` (ADR-018). `role_prompt` ditempel di bawah header yang menyatakan ia tak bisa
melonggarkan apa pun; `can_spawn` dipaksa `false` sampai D4c. `llm.caps()` menambah metadata `tool_use`
(`yes|experimental|none`), `vision`, `local`, `custom` dan diekspos di `GET /config/providers`;
`resolve_agent_llm()` menyusun rantai provider (primary + `fallback[]`), menolak `tool_use=none` dan vendor
non-lokal untuk `data_policy=local_only`. Fallback dipakai hanya bila provider gagal **sebelum** putaran itu
mengeluarkan teks/tool call, dan memunculkan event `fallback` di UI (ADR-019). Audit row kini memuat
`agent_id`, `provider`, `model` (skema dynamic v10). UI: editor agent di tab Config + pemilih agent di composer
chat. Diuji di emulator lewat `tools/dast-e2e/run.py --agent` (99/99) dan tes unit `test_agent_defs.py`,
`test_agent_def_loop.py`, `test_ui_agent_defs.py` (+ tambahan di `test_dynamic_agent_policy.py` dan
`test_agent_dynamic_tools.py`). Belum dikerjakan di sini: limiter per provider dan usage accounting
(dipindah ke D4c/D4d bersama sub-agent), serta override definisi per scan.

**D4c — Sub-agent (≈2 minggu, risiko tertinggi di D4)**
- Generalisasi `_loop` (tool set, cfg, budget, ctx), `spawn_agent/await_agents`, `agent_runs`, transcript sub-agent (`parent_session_id`).
- Sub-agent sebagai run di `runs.py` (park-then-resume per run anak, wake-up induk), device lock, limiter per provider, `Stop agent`/stop per run.
- **Tidak dirilis sebelum Bypass + safety floor lolos review keamanan** (§14 #6).

*Status D4c (selesai)*: `web/app/agent/subagents.py` menambah tiga tool — `list_agents`, `spawn_agent`,
`await_agents` — dan hanya ditawarkan ke definisi dengan `can_spawn`. Satu spawn = **satu sesi chat sendiri**
(`ChatSessions.parent_id`) dengan run sendiri di `runs.py` dan satu baris di tabel baru `AgentRuns`; tidak ada
primitif baru di `_loop` (yang sudah menerima tool set/cfg/budget/ctx sejak D4b). Tiga aturan ditegakkan di
server: kedalaman 1 (`narrow_for_child()` mengosongkan `can_spawn`, dan tool spawn tidak ditawarkan ke anak),
hanya mempersempit (cap, allowlist, budget, data_policy anak = miliknya **di-dalam** milik induk), dan hasil anak
kembali lewat `wrap()` sebagai data. Definisi efektif di-*snapshot* ke baris run saat spawn, jadi mengedit atau
menghapus definisi tidak mengubah run yang sedang jalan maupun run parkir yang nanti dilanjutkan (ADR-021).
Anggaran aksi/waktu dibagi satu keluarga sesi lewat kolom baru `dyn_agent_actions.root_session_id` (skema
dynamic v11). Limiter per provider ada di `web/app/agent/limiter.py` (semaphore per provider, `claude-oauth` = 1),
device lock per device di `dynamic_tools.device_lock()`, dan `POST /chat/{sid}/stop` kini menghentikan induk +
seluruh anak hidup (`children_stopped`), sedangkan stop per run = stop sesi anak itu sendiri.
UI: strip "Sub-agents of this chat" di atas composer (nama agent, state, vendor, tombol buka transcript),
transcript anak masuk daftar sesi di bawah induknya, dan checkbox *May delegate* di editor agent.

**Wake-up orchestrator dibatalkan** (ADR-020): `await_agents` memblokir di dalam tool call induk (run sudah
hidup di luar request HTTP dan loop mengirim `ping`), jadi tidak ada jalur bangun-tidur dan tidak ada race antara
anak yang selesai dan induk yang parkir. Anak yang parkir dilaporkan `parked`; analis menyetujuinya di transcript
anak itu (lewat `/confirm-tool` miliknya) dan hook route menutup barisnya — "antrean persetujuan terpadu" = daftar
sesi dengan anak di bawah induk. Anak yang selesai tanpa ditunggu tidak hilang: ringkasannya ada di barisnya.

Diuji di emulator lewat `tools/dast-e2e/run.py --agent` (110/110) dan tes unit `test_agent_subagents.py`,
`test_ui_subagents.py` (+ tambahan di `test_agent_defs.py`, `test_agent_route.py`,
`test_dynamic_agent_policy.py`). Belum dikerjakan di sini: usage/token accounting dan preset bawaan (D4d),
serta mode **Bypass** yang tetap tidak ada sebagai nilai (§14 #6) — jadi catatan "tidak dirilis sebelum Bypass
+ safety floor lolos review keamanan" masih berlaku untuk rilis, bukan untuk kode ini.

**D4d — Preset, reviewer, usage (≈1 minggu)**
- Preset bawaan (Traffic Analyst, Crypto & Storage Verifier, PoC Writer, Device Operator, Independent Reviewer), usage accounting (token per run), rincian per agent di Appendix A report.

*Status D4d (selesai)*: lima preset bawaan di `web/app/agent/agents.py` — **Traffic Analyst** (cap plan),
**Crypto & Storage Verifier** (ask, boleh draft probe pasif), **PoC Writer** (ask), **Device Operator** (ask,
hanya start/stop sesi), **Independent Reviewer** (plan, disarankan provider berbeda) — semuanya copy-only seperti
Orchestrator, dan hanya **satu run hidup per definisi** per chat (aturan "maks. 1 Device Operator per device").
Usage accounting nyata: parser stream memunculkan event `usage` (Anthropic dari `message_start`/`message_delta`,
Ollama dari objek `done`, OpenAI/DeepSeek lewat `stream_options.include_usage`; endpoint kustom tidak dikirimi
field itu dan memang tidak melaporkan apa pun), `_loop` mencatat tiap putaran ke tabel baru `AgentUsage`
(session, provider, model), dan angkanya tampil di strip sub-agent serta `GET /chat/{sid}/agent-runs`. Tidak ada
estimasi token (ADR-023). Appendix agent di report: `dynamic_summary.json` kini memuat `agents[]` (agent, vendor,
model, allow/ask/deny, token, `role_hash`), `DynamicSummary` meneruskannya, dan template Android merender tabel
"AI agents used in this session" — `TEMPLATE_VERSION` dinaikkan **15 → 16** bersama
`_HTML_REPORT_TEMPLATE_VERSION`.

**Mode Bypass (§7.1) dibangun** (ADR-022): nilai keempat `agent_mode`, satu-satunya efeknya tier `modify_device`
jadi ALLOW. Lantai keamanan tidak berubah sedikit pun — scope lock, larangan mengarmir probe `bypass`, consent,
anggaran bersama, dan cap definisi agent tetap berlaku. Dibatasi tiga hal: wajib `acknowledge: true` (dialog
danger di UI), hanya device lab/emulator kecuali `DYNAMIC_AGENT_BYPASS_PHYSICAL=1`, dan `session_mode()`
menurunkannya ke **Plan** setiap kali dibaca bila sesi tidak lagi `running`/`paused` atau device tak memenuhi
syarat. Setiap aksi tercatat dengan `approver: bypass_mode` dan UI menampilkan banner permanen. Skema dynamic
naik ke **v12** (CHECK `agent_mode` dibangun ulang agar menerima `bypass`). Catatan §14 #6 tetap: **review
keamanan sebelum rilis** — yang dibangun sengaja kecil dan mudah ditinjau.

Belum dikerjakan: *cost cap* dalam mata uang (butuh tabel harga per model, §14 #8) dan sinyal "consent dicabut"
tersendiri (saat ini pencabutan consent = sesi berakhir, yang sudah menurunkan mode).

Diuji di emulator lewat `tools/dast-e2e/run.py --agent` dan tes unit `test_agent_usage.py` (+ tambahan di
`test_dynamic_agent_policy.py`, `test_dynamic_store.py`, `test_ui_agent_mode.py`, `test_agent_subagents.py`,
`HtmlReporterTest.java`).

Estimasi tambahan akibat multi-agent: **±3–4 minggu** di atas rencana D4 semula. Urutan wajib: D4a → D4b → D4c → D4d.

### Fase D5 — iOS (≈3–4 minggu, risiko tertinggi)
- Backend `ios_frida` (usbmux/`frida-server` pada device jailbroken; Corellium sebagai opsional kemudian), probe: Keychain, `NSUserDefaults`, `NSURLSession` trust evaluation, jailbreak detection.
- Cakupan lebih sempit dari Android pada rilis pertama; dokumentasikan secara jujur.

### Fase D6 — CI/Automation & compare (≈2–3 minggu)
- `deploy/runner.Dockerfile` (emulator headless), mode **automated** (flow YAML via UiAutomator2), `malimite-ci --dynamic`, gate `--fail-on-confirmed`.
- Session compare (antar build), job nightly E2E.

### Fase D7 — Hardening & observability (paralel dengan Phase 6/7 di `PHASES.md`)
- Metrik (sesi aktif, event/s, drop rate, runner heartbeat), retention, audit log consent, load test 500k event, pen-test internal terhadap runner channel.

### Ringkasan dependensi
`D0 → D1 → {D2, D4a (setelah D3) → D4b → D4c → D4d}`; `D3` butuh `D1`(+`D2` untuk finding jaringan); `D5` independen setelah `D1` kontrak stabil; `D6` butuh `D3`.

---

## 12. Daftar file yang akan disentuh (perkiraan)

Baru: `runner/**`, `probes/**`, `web/app/dynamic/**` (termasuk `agents.py`, `policy.py`), `web/app/agent/limiter.py`, `web/tests/test_dynamic_*.py`, `deploy/runner.Dockerfile`, `docs/dynamic-analysis/{PROTOCOL,ADR}.md`, `tests/fixtures/vuln-app/**`.
Modifikasi: `web/app/main.py` (include router, `ScanDetail` field, delete scan ikut hapus dynamic), `web/app/db.py` (`_ensure_dynamic_columns`, query verdict), `web/app/models.py`, `web/app/config.py` (`DYNAMIC_ENABLED`, retention, batas), `web/app/agent/tools.py` (tool dynamic, `spawn_agent`), `web/app/agent/loop.py` (generalisasi `_loop`, approval Future), `web/app/agent/llm.py` (`PROVIDER_CAPS`, capture usage), `web/app/agent/llm_config.py` (kapabilitas di `GET /config/providers`), `web/app/agent/store.py` (`parent_session_id`), `web/index.html` (tab, halaman, komponen), `core/.../{HtmlReporter,SarifExporter,ReportRenderer,SqliteStore}.java`, `core/.../report-template/*.html`, `tools/malimite-ci/malimite_ci.py`, `README.md`, `PHASES.md` (tambah Phase 9 "Dynamic Analysis" — nomor menyesuaikan), `THIRD_PARTY_NOTICES.md`, `.github/workflows/ci.yml` (job unit `runner/` + nightly).

---

## 13. Risiko utama

| Risiko | Dampak | Mitigasi |
|---|---|---|
| Anti-instrumentation pada app target (RASP/Frida detection) membuat probe tidak stabil | verdict `INCONCLUSIVE` banyak | Deteksi & laporkan eksplisit (`detect.frida` event); tampilkan kapan hasil tak dapat dipercaya; jangan klaim bypass RASP komersial (selaras catatan di `assessment_catalog`) |
| Fragmentasi Android/Frida versi | Setup device rapuh | Device health check + auto-match frida-server; matriks versi terdukung terdokumentasi |
| UI SPA satu-file 7.5k baris makin besar | Maintainability | Komponen dynamic ditulis modular di blok terpisah; pertimbangkan memecah `index.html` jadi ES modules **hanya** jika disetujui (di luar scope ini) |
| Volume event membebani browser/SQLite | Lag/OOM | Batching, rate-limit probe, virtualized list, ring buffer, keyset pagination |
| Lisensi frida/mitmproxy | Distribusi | Tidak dibundel; lisensi diverifikasi sebelum D1 merge |
| False assurance ("not reproduced" dibaca "aman") | Risiko produk | §4.2: label, coverage gating, tidak pernah auto-FP, disclaimer di report |
| Scope creep ke "full pentest framework" | Jadwal | §1.2 non-tujuan; backlog terpisah |
| Prompt-injection lintas-agent (isi traffic/log → sub-agent → orchestrator) | Eskalasi aksi / spawn tak diinginkan | Hasil sub-agent = data tak tepercaya (`wrap()`); orchestrator tak bisa membuat definisi; tools_allowlist & floor ditegakkan server; test injection (§10) |
| Ledakan biaya & rate-limit saat banyak agent | Tagihan / 429 / OAuth burst-limit | Anggaran bersama per sesi, cap spawn, limiter per provider (claude-oauth = 1), usage accounting |
| Parser stream belum tentu mengekspos `usage`; tool-use ollama/glm tak terverifikasi | Accounting tak akurat; agent gagal memanggil tool | Verifikasi di D4b; label `experimental`; blok provider `tool_use=none` |
| Kompleksitas wake-up induk & persetujuan banyak run anak | Induk menggantung / hasil sub-agent hilang | Park-then-resume (tanpa primitif baru), `finally_` menulis hasil ke riwayat induk, test race & pembatalan; run yang hilang saat restart dapat dilanjutkan dari transcript |
| UI `main` terus berubah (3.700 baris `index.html` dalam 38 commit) | Mockup/plan cepat usang | Mockup v2 memakai kelas CSS & pola komponen asli; sinkronisasi dengan `main` sebelum implementasi D1 dan sebelum tiap sub-fase |
| Konteks sensitif dikirim ke banyak vendor LLM | Kebocoran data / kepatuhan | `data_policy`, redaksi sebelum LLM, provider+model per agent tercatat di audit & report |

---

## 14. Keputusan yang masih perlu dari Anda

1. **Target platform rilis pertama**: Android emulator saja (rekomendasi, D1–D4) lalu iOS (D5), atau iOS sejak awal?
2. **Model deployment runner**: runner di host yang sama dengan web (mode "local", paling sederhana) vs host terpisah (lebih aman, lebih rumit). Rencana ini mendukung keduanya lewat WS; mana yang jadi *default doc*?
3. **Multi-user**: apakah web dipakai tim (butuh per-user consent/audit, kini hanya satu `API_KEY` global)? Mempengaruhi D7.
4. **Lisensi/distribusi**: boleh mem-bundle frida/mitmproxy di image Docker, atau hanya instruksi instalasi?
5. **Corellium / device farm** di roadmap atau di luar scope?
6. **Mode Bypass untuk agent (§7.1)**: *dijawab — dibangun di D4d* dengan batas emulator/lab + acknowledgement + penurunan otomatis ke Plan (ADR-022). Yang masih diperlukan: **review keamanan sebelum rilis**, bukan sebelum kode.
7. **Independent Reviewer**: wajib memakai provider/model berbeda dari Orchestrator (cross-check sungguhan) atau hanya disarankan?
8. **Batas biaya**: cukup batas token/aksi per sesi, atau perlu *cost cap* dalam mata uang per run (butuh tabel harga per model)?
9. **Berbagi definisi agent per tim**: apakah definisi/preset perlu dibagikan antar pengguna (terkait #3 multi-user), atau tetap per instalasi?

---

## 15. Sinkronisasi dengan `main` (revisi 2)

Revisi ini memeriksa `main` @ `9a11f3c` (38 commit setelah `e2b8b39`) dan menyesuaikan rencana. Fakta yang diverifikasi langsung di kode: `agent/runs.py` (generik, `RUNS[sid]`, `follow/attach/stop`), `resolve_llm(..., session)` + `llm_config.get_custom`, `PROVIDERS` masih 7 built-in, rute `chat/{sid}/attach|stop`, prefix sumber di `HtmlReporter.buildFindings`, `TEMPLATE_VERSION="9"`.

| Perubahan di `main` | Dampak | Bagian yang direvisi |
|---|---|---|
| `runs.py`: generasi chat hidup di luar request HTTP; satu `Run` per session id; konfirmasi tetap park-then-resume | Approval berbasis Future **dibatalkan**; sub-agent = run anak di `runs.py` | §7.3, §7.5, §10, §11 D4c, §13 |
| Custom LLM provider + Ollama native + `default_provider/model` di Config | Dropdown agent memuat provider kustom & `models` tersimpan; kapabilitas tool-use tetap tak ada → semua kustom = `experimental` | §7.4 |
| Triage berlaku ke semua kemunculan satu `RuleId`; UI satu kartu per rule | **Verdict dinamis per rule**, bukti per kemunculan; endpoint `dynamic/verify` menerima `rule_ids[]` | §2.1 A4, §3, §6 |
| Java menurunkan sumber dari prefix `RuleId`, bukan kolom `Source` | Finding dinamis memakai prefix `DYN-`; cabang `DYNAMIC` di `HtmlReporter` | §2.1 A4, §8 |
| `TEMPLATE_VERSION` Java & `_HTML_REPORT_TEMPLATE_VERSION` Python = `"9"` | Naikkan ke `"10"` bersamaan | §8, §11 D3 |
| iOS native engine; iOS Light Scan dihapus | Catat `static_engine`; manfaatkan `rules_not_evaluated` | §3, §4.4 |
| Tab **Decompiled** menggantikan Functions/Strings/Resources/Entry Points; link "View in Decompiled ›" sudah ada | Stack frame event dynamic dapat membuka kode; mockup harus memakai bar tab baru | Mockup v2 |
| Dialog in-app (`uiConfirm/uiPrompt/uiAlert`), tanpa toast, drawer `.llm-drawer` 520px | Consent, konfirmasi Bypass, dan umpan balik memakai pola yang sama (tanpa toast) | Mockup v2 |
| CI Python = `unittest discover web/tests` (394 test) | Test `runner/` butuh langkah CI sendiri | §10 |

**Keputusan yang sudah diambil pada revisi ini**
1. **Navigasi global**: satu item nav **"Dynamic"** dengan sub-nav (Devices · Probes · Agents) mengikuti pola sub-nav Decompiled; provider LLM tetap dikelola di Config (editor agent menautkan ke Config). Di scan detail: tab **Dynamic** setelah Assessment.
2. **Granularitas verdict**: per rule (`RuleId`), bukti per kemunculan.
3. Branch docs digabung dengan `main` agar referensi kode akurat.

**Kandidat integrasi UI yang tersedia di `main`**: tombol "Verify dynamically" di kartu rule dan di drawer Assessment (bagian "Dynamic checking" sudah ada); batch memakai pola modal Select/Log Auto Enhance; empty state Vulnerabilities sudah menyebut "consider running dynamic analysis as well".

---

## 16. Backlog (Post-D2 Follow-ups)

- **Expand Android dynamic probe coverage & rule clarity (`Verify dynamically…`)** *(2026-12-09)*: Keep the current 8 rule mappings across `probes/android/` for now, and revisit later:
  1. Audit remaining static Android `MASTG-TEST-*` rules from real scans (e.g. insecure `TrustManager`/`HostnameVerifier`, `SQLite` plaintext storage, `Clipboard`, `Biometric`, weak `Random`/PRNG, etc.) and add runtime Frida probes + declarative verdicts where runtime behavior can conclusively decide the rule.
  2. Keep purely structural/manifest/key-origin rules excluded (or explicitly explain static-only vs runtime-verifiable coverage in the **Verify dynamically…** modal).
