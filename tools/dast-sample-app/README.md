# Malimite Demo Wallet (DAST sample app)

A deliberately insecure wallet app (`io.malimite.sample.wallet`) for Malimite end-to-end tests. One run triggers
every Android probe in `probes/android/` and every dynamic network finding in `web/app/dynamic/flows.py`, and the
static scan reports the rule each probe verifies. All keys, tokens and passwords are fake demo values. Never ship it.

    tools/dast-sample-app/build.sh            # -> tools/dast-sample-app/build/malimite-demo-wallet.apk
    adb install build/malimite-demo-wallet.apk
    adb shell am start -n io.malimite.sample.wallet/.MainActivity --es scenario all    # or one scenario name
    adb logcat -s MalimiteSample

Same toolchain as `tools/dast-lab-app`: javac, d8, aapt2, zipalign, apksigner. No Gradle, no dependencies.
Each build signs with a throwaway key in `build/`, so uninstall before installing a build from another checkout.

## Running it

The main screen has one button per scenario, "Run all", a WebView and a log. Headless, the `scenario` string extra
does the same. Scenarios run in order on one worker thread (network never on the main thread):
crypto, storage, root, login, apikey, pinning, webview, ipc. "Run all" takes about 25 s.

Every scenario logs one result line with tag `MalimiteSample`:

    MALIMITE_SAMPLE <scenario> <ok|fail> <detail>
    MALIMITE_SAMPLE all ok 8/8 scenarios ok

Lines named `<scenario>.<step>` (`login.cleartext_post`, `pinning.pin`, `ipc.deeplink`, `ipc.push`, ...) are
details. `MainActivity` is `singleTop`: a second `am start` while it is on top is delivered to `onNewIntent`, so the
`ipc.intent.recv` event for MainActivity appears only on a cold start.

## Scenarios

| Scenario | What it does | Probe / event | Expected verdict | Expected static rule | Expected network finding |
|---|---|---|---|---|---|
| crypto | AES/ECB with a key from a hardcoded string, DES/CBC with hardcoded key bytes and static IV, AES-256-GCM with an AndroidKeyStore key (done right), RSA-2048 SHA256withRSA sign/verify, MD5, SHA-1, HMAC-SHA256 with a hardcoded key | crypto-cipher-trace / `crypto.cipher.init` | 0232 CONFIRMED, 0221 CONFIRMED | 0232, 0221, 0212, 0208, 0307; ASSESS-KEYSTORE present | - |
| storage | `session_token`, `password` in plain SharedPreferences; files in internal storage and app-specific external storage through all four `FileOutputStream` overloads (`File`, `File,true`, `String,true`, `String`) | prefs-write-trace / `storage.prefs.write`; file-write-trace / `storage.file.write` | 0287 CONFIRMED, 0202 CONFIRMED | 0287, 0202, 0202b | - |
| root | su paths, Superuser.apk, `/data/adb/magisk`, test-keys, Magisk package; frida-server files, port 27042, `frida` in `/proc/self/maps`. Observe only, the app continues | detect-root-frida / `detect.root`, `detect.frida` | 0324 CONFIRMED, 0324b REFUTED | 0324, 0369; ASSESS-ROOT-DETECTION, ASSESS-FRIDA-DETECTION present | - |
| login | `POST http://httpbin.org/post` with username/password form body, `Authorization: Basic`, `Cookie`, `X-Api-Key`; then `GET https://jsonplaceholder.typicode.com/posts/1` | traffic / `net.http` | - | 0233, 0233b, 0235 | DYN-NET-CLEARTEXT httpbin.org, DYN-NET-CREDS httpbin.org (authorization, cookie, x-api-key) |
| apikey | `GET https://httpbin.org/get?api_key=..&token=..` and the same over http | traffic / `net.http` | - | 0233, 0233b | DYN-NET-URLSECRET httpbin.org/get (api_key, token), DYN-NET-CLEARTEXT httpbin.org |
| pinning | `HttpsURLConnection` to `https://httpbin.org/anything/pinned` with a custom `X509TrustManager`: platform validation (`X509TrustManagerExtensions`), then an SPKI pin on the validated chain | net-pinning-observe / `net.tls.pin` (proxy side) | - (assessment only) | ASSESS-SSL-PINNING present | none; `pinning_observed` INFO candidate under MITM |
| webview | JavaScript on, `addJavascriptInterface(WalletBridge)`, file access on; loads `file://.../files/receipt.html`, `loadData`, `https://example.org/`, `http://example.com/wallet/help` | webview-load / `webview.load` | 0233 CONFIRMED, 0252 CONFIRMED | 0252, 0334, 0233 | DYN-NET-CLEARTEXT example.com |
| ipc | explicit broadcast to the exported `PushReceiver`; deep link `malimitewallet://transfer?to=demo-merchant&amount=12.50` into the exported `TransferActivity` (closes itself after 1.5 s when opened by the app) | intent-recv / `ipc.intent.recv` | - (probe maps no rule) | 0364, 0366, 0393, 0394 | - |

Also reported by the static scan from the manifest: 0216 and 0262 (`allowBackup=true`), 0242 (NSC without
pin-set). `expected.json` holds the same mapping for the E2E harness.

Static rules that this app does not produce:

- **MASTG-TEST-0324b** (root detection absent) is an ABSENCE rule; the app has root detection, so 0324 fires
  instead. The probe still returns REFUTED for 0324b, which has no static row to land on.
- **MASTG-TEST-0286** (NSC trusts user CAs): the NSC does trust user CAs, but the scanner reads `res/xml` from the
  raw APK, which is binary XML; `Files.readString` fails and the error is ignored in
  `JadxIngest.ingestResources`, so no NSC snippet is stored for any compiled APK. A scanner gap.

The `detect.frida` event (a frida-server file on the device) makes correlate mark any otherwise undecided rule
INCONCLUSIVE. Every rule the probes map is decided by an event here, so this changes nothing in a full run.

## Certificate pinning

`Scenarios.HTTPBIN_PINS` pins the CA keys of httpbin.org's chain (Let's Encrypt Root YE, ISRG Root X2,
ISRG Root X1), not the leaf, so certificate renewals do not break it. Without a proxy the log shows
`PIN PASS httpbin.org -> 200`. With a MITM CA (user or system), platform validation passes but the validated chain
ends at the proxy CA, the pin check throws, and the log shows `pinning fail PIN FAIL ...`, so "Run all" reports
`all fail 7/8`. That is the expected result under interception.

If httpbin.org changes CA, recompute the pins with `./pins.py [host]` (needs the openssl CLI) and update
`HTTPBIN_PINS`.

## Network endpoints

httpbin.org, jsonplaceholder.typicode.com, example.org and example.com. Requests time out after 15 s each.
