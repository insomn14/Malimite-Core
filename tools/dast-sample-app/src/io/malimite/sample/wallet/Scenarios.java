package io.malimite.sample.wallet;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.http.X509TrustManagerExtensions;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * The wallet's features, each written the way a careless real app would, so Malimite's static rules and Frida
 * probes both have something to find. All keys, tokens and passwords are fake demo values.
 * Every method runs on the worker thread and returns a one-line detail, or throws on failure.
 */
final class Scenarios {
    private final MainActivity app;

    Scenarios(MainActivity app) {
        this.app = app;
    }

    // ── 1. Login: credentials over cleartext, then a TLS call ────────────────────────────────────────────

    String login() throws Exception {
        // The login API is still on http:// (MASTG-TEST-0233): body and headers travel in cleartext.
        HttpURLConnection c = (HttpURLConnection) new URL("http://httpbin.org/post").openConnection();
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        c.setRequestProperty("Authorization", "Basic " + Base64.encodeToString(
                "demo.user:DemoPass123!".getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        c.setRequestProperty("Cookie", "wallet_session=demo-session-0000-FAKE");
        c.setRequestProperty("X-Api-Key", "demo-api-key-0000-FAKE");
        byte[] body = "username=demo.user&password=DemoPass123%21".getBytes(StandardCharsets.UTF_8);
        int status = send(c, body);
        app.step("login", "cleartext_post", status == 200, "POST http://httpbin.org/post -> " + status);
        int tls = send((HttpURLConnection) new URL("https://jsonplaceholder.typicode.com/posts/1").openConnection(), null);
        app.step("login", "https_profile", tls == 200, "GET https://jsonplaceholder.typicode.com/posts/1 -> " + tls);
        if (status != 200 || tls != 200) throw new IllegalStateException("http " + status + ", https " + tls);
        return "http POST 200, https GET 200";
    }

    // ── 2. API key and token in the URL query ────────────────────────────────────────────────────────────

    String apiKeyInUrl() throws Exception {
        String query = "?api_key=demo-api-key-0000-FAKE&token=demo-token-0000-FAKE&currency=EUR";
        int https = send((HttpURLConnection) new URL("https://httpbin.org/get" + query).openConnection(), null);
        int http = send((HttpURLConnection) new URL("http://httpbin.org/get" + query).openConnection(), null);
        app.step("apikey", "https", https == 200, "GET https://httpbin.org/get?api_key=..&token=.. -> " + https);
        app.step("apikey", "http", http == 200, "GET http://httpbin.org/get?api_key=..&token=.. -> " + http);
        if (https != 200 || http != 200) throw new IllegalStateException("https " + https + ", http " + http);
        return "https 200, http 200";
    }

    // ── 3. Certificate pinning on HttpsURLConnection ─────────────────────────────────────────────────────

    /**
     * SPKI pins for httpbin.org's CA chain (Let's Encrypt Root YE, ISRG Root X2, ISRG Root X1). Pinning roots, not
     * the leaf, survives certificate renewals. Recompute with tools/dast-sample-app/pins.py if the host changes CA.
     */
    static final Set<String> HTTPBIN_PINS = new HashSet<>(Arrays.asList(
            "sha256/sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=",
            "sha256/diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",
            "sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M="));

    String pinning() throws Exception {
        String host = "httpbin.org";
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((KeyStore) null);
        X509TrustManager platform = (X509TrustManager) tmf.getTrustManagers()[0];
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{new PinningTrustManager(platform, host, HTTPBIN_PINS)}, null);
        HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + host + "/anything/pinned").openConnection();
        c.setSSLSocketFactory(ctx.getSocketFactory());
        try {
            int status = send(c, null);
            app.step("pinning", "pin", true, "PIN PASS " + host + " -> " + status);
            return "PIN PASS: " + host + " matched a pinned CA key, HTTP " + status;
        } catch (javax.net.ssl.SSLException e) {
            // A proxy CA in front of the app ends here: the expected result under MITM.
            app.step("pinning", "pin", false, "PIN FAIL " + host + ": " + e.getMessage());
            throw new Exception("PIN FAIL: " + host + ": " + e.getMessage(), e);
        }
    }

    /** Platform validation first, then the validated chain must contain a pinned public key. */
    static final class PinningTrustManager implements X509TrustManager {
        private final X509TrustManager platform;
        private final X509TrustManagerExtensions ext;
        private final String host;
        private final Set<String> pins;

        PinningTrustManager(X509TrustManager platform, String host, Set<String> pins) {
            this.platform = platform;
            this.ext = new X509TrustManagerExtensions(platform);
            this.host = host;
            this.pins = pins;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            List<X509Certificate> verified = ext.checkServerTrusted(chain, authType, host);
            List<String> seen = new ArrayList<>();
            for (X509Certificate cert : verified) {
                String pin = spkiPin(cert);
                if (pins.contains(pin)) return;
                seen.add(pin);
            }
            throw new CertificateException("certificate pin mismatch for " + host + ", chain " + seen);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client certificates are not accepted");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return platform.getAcceptedIssuers();
        }

        static String spkiPin(X509Certificate cert) throws CertificateException {
            try {
                byte[] spki = cert.getPublicKey().getEncoded();
                return "sha256/" + Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(spki), Base64.NO_WRAP);
            } catch (Exception e) {
                throw new CertificateException(e);
            }
        }
    }

    // ── 4. Crypto: broken and correct uses side by side ──────────────────────────────────────────────────

    String crypto() throws Exception {
        byte[] msg = "transfer 12.50 DEMO to demo-merchant".getBytes(StandardCharsets.UTF_8);
        List<String> done = new ArrayList<>();

        // AES in ECB mode with a key from a hardcoded string (MASTG-TEST-0232, MASTG-TEST-0212).
        SecretKeySpec ecbKey = new SecretKeySpec("MalimiteDemoKey0".getBytes(StandardCharsets.UTF_8), "AES");
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        ecb.init(Cipher.ENCRYPT_MODE, ecbKey);
        byte[] ecbOut = ecb.doFinal(msg);
        Cipher ecbDec = Cipher.getInstance("AES/ECB/PKCS5Padding");
        ecbDec.init(Cipher.DECRYPT_MODE, ecbKey);
        check(Arrays.equals(msg, ecbDec.doFinal(ecbOut)), "AES/ECB round trip");
        done.add("AES/ECB");

        // DES with hardcoded key bytes and a static IV (MASTG-TEST-0221, MASTG-TEST-0212).
        SecretKeySpec desKey = new SecretKeySpec(new byte[]{0x4d, 0x61, 0x6c, 0x69, 0x6d, 0x69, 0x74, 0x65}, "DES");
        IvParameterSpec desIv = new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8});
        Cipher des = Cipher.getInstance("DES/CBC/PKCS5Padding");
        des.init(Cipher.ENCRYPT_MODE, desKey, desIv);
        byte[] desOut = des.doFinal(msg);
        des.init(Cipher.DECRYPT_MODE, desKey, desIv);
        check(Arrays.equals(msg, des.doFinal(desOut)), "DES round trip");
        done.add("DES/CBC");

        // Done right: AES-256-GCM with a key generated in the Android Keystore and a fresh IV.
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder("wallet-data-key",
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        SecretKey gcmKey = kg.generateKey();
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, gcmKey);
        byte[] gcmOut = gcm.doFinal(msg);
        Cipher gcmDec = Cipher.getInstance("AES/GCM/NoPadding");
        gcmDec.init(Cipher.DECRYPT_MODE, gcmKey, new GCMParameterSpec(128, gcm.getIV()));
        check(Arrays.equals(msg, gcmDec.doFinal(gcmOut)), "AES/GCM round trip");
        done.add("AES/GCM(keystore)");

        // RSA-2048 key pair, SHA256withRSA signature over the transfer.
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(kp.getPrivate());
        signer.update(msg);
        byte[] sig = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(kp.getPublic());
        verifier.update(msg);
        check(verifier.verify(sig), "RSA signature verify");
        done.add("SHA256withRSA");

        // Weak digests for a "device fingerprint" and a "checksum".
        String md5 = hex(MessageDigest.getInstance("MD5").digest(msg));
        String sha1 = hex(MessageDigest.getInstance("SHA-1").digest(msg));
        done.add("MD5=" + md5.substring(0, 8));
        done.add("SHA-1=" + sha1.substring(0, 8));

        // Request signing with an HMAC key baked into the app.
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[]{0x64, 0x65, 0x6d, 0x6f, 0x2d, 0x68, 0x6d, 0x61, 0x63}, "HmacSHA256"));
        done.add("HMAC=" + hex(mac.doFinal(msg)).substring(0, 8));
        return String.join(", ", done);
    }

    // ── 5. Storage: secrets in SharedPreferences, files on external storage ──────────────────────────────

    String storage() throws Exception {
        // Session token and password in plain SharedPreferences (MASTG-TEST-0287), not EncryptedSharedPreferences.
        SharedPreferences.Editor prefs = app.getSharedPreferences("wallet_session", Context.MODE_PRIVATE).edit();
        prefs.putString("session_token", "demo-session-0000-FAKE");
        prefs.putString("password", "DemoPass123!");
        prefs.putString("user_name", "demo.user");
        prefs.apply();

        List<String> written = new ArrayList<>();
        File internal = app.getFilesDir();
        write(new FileOutputStream(new File(internal, "profile.json")), "{\"user\":\"demo.user\"}");
        write(new FileOutputStream(new File(internal, "history.log").getAbsolutePath(), true), "login\n");
        written.add("internal profile.json, history.log(append)");

        // Exports on app-specific external storage, readable without this app's sandbox (MASTG-TEST-0202).
        File external = app.getExternalFilesDir(null);
        if (external == null) throw new IllegalStateException("no external storage");
        write(new FileOutputStream(new File(external, "statement.csv")), "date,amount\n2026-01-01,12.50\n");
        write(new FileOutputStream(new File(external, "transactions.log"), true), "transfer 12.50\n");
        write(new FileOutputStream(new File(external, "audit.log").getAbsolutePath(), true), "session start\n");
        write(new FileOutputStream(new File(external, "session_backup.txt").getAbsolutePath()),
                "token=demo-session-0000-FAKE\n");
        written.add("external statement.csv, transactions.log(append), audit.log(append), session_backup.txt");
        return "prefs session_token+password, " + String.join(", ", written);
    }

    // ── 7. IPC: deep link into the exported transfer screen, broadcast to the exported receiver ──────────

    String ipc() {
        Intent push = new Intent(app, PushReceiver.class);
        push.putExtra("title", "Payment received");
        push.putExtra("amount", "12.50");
        app.sendBroadcast(push);
        Intent link = new Intent(Intent.ACTION_VIEW,
                Uri.parse("malimitewallet://transfer?to=demo-merchant&amount=12.50"));
        link.setPackage(app.getPackageName());
        link.putExtra("from_app", true);
        link.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        app.startActivity(link);
        return "broadcast to PushReceiver, deep link malimitewallet://transfer?to=demo-merchant&amount=12.50";
    }

    // ── 8. Root and Frida checks: observe only, the app never exits ──────────────────────────────────────

    String rootAndFrida() {
        List<String> hits = new ArrayList<>();
        String[] suPaths = {"/system/xbin/su", "/system/bin/su", "/sbin/su", "/system/app/Superuser.apk",
                "/data/adb/magisk", "/data/local/xbin/su"};
        for (String p : suPaths) if (new File(p).exists()) hits.add(p);
        if (Build.TAGS != null && Build.TAGS.contains("test-keys")) hits.add("test-keys");
        try {
            app.getPackageManager().getPackageInfo("com.topjohnwu.magisk", 0);
            hits.add("magisk app");
        } catch (PackageManager.NameNotFoundException ignored) {
        }

        List<String> frida = new ArrayList<>();
        for (String p : new String[]{"/data/local/tmp/frida-server", "/data/local/tmp/re.frida.server"}) {
            if (new File(p).exists()) frida.add(p);
        }
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", 27042), 300);
            frida.add("port 27042 open");
        } catch (Exception ignored) {
        }
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/maps"))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.contains("frida") || line.contains("gum-js-loop")) {
                    frida.add("frida in maps");
                    break;
                }
            }
        } catch (Exception ignored) {
        }
        app.step("root", "root", true, "rooted=" + !hits.isEmpty() + " " + hits);
        app.step("root", "frida", true, "frida=" + !frida.isEmpty() + " " + frida);
        return "rooted=" + !hits.isEmpty() + " frida=" + !frida.isEmpty() + " (observe only, app continues)";
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────────────

    private static int send(HttpURLConnection c, byte[] body) throws Exception {
        c.setConnectTimeout(15000);
        c.setReadTimeout(15000);
        try {
            if (body != null) {
                try (OutputStream out = c.getOutputStream()) {
                    out.write(body);
                }
            }
            int status = c.getResponseCode();
            try (InputStream in = status < 400 ? c.getInputStream() : c.getErrorStream()) {
                if (in != null) while (in.read(new byte[4096]) != -1) { /* drain */ }
            }
            return status;
        } finally {
            c.disconnect();
        }
    }

    private static void write(FileOutputStream out, String text) throws Exception {
        try (FileOutputStream o = out) {
            o.write(text.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void check(boolean ok, String what) {
        if (!ok) throw new IllegalStateException(what + " failed");
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
