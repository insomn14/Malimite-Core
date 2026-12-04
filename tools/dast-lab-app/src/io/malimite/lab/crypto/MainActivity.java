package io.malimite.lab.crypto;

import android.app.Activity;
import android.os.Bundle;
import android.util.Base64;
import android.widget.TextView;

import java.io.File;
import java.nio.charset.StandardCharsets;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * Each launch encrypts once with ECB mode and a hardcoded key, both on purpose (MASTG-TEST-0221 and
 * MASTG-TEST-0212), so the static scan has a finding and a dynamic session can confirm it at runtime.
 * The hardcoded key is for the static scan only: no probe claims 0212, since runtime cannot tell a constant key apart.
 * No root or Frida detection and no network, so nothing stops the code path from running.
 */
public class MainActivity extends Activity {
    private static final byte[] KEY = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        try {
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"));
            byte[] out = cipher.doFinal("malimite-lab".getBytes(StandardCharsets.UTF_8));
            view.setText("AES/ECB ciphertext: " + Base64.encodeToString(out, Base64.NO_WRAP));
        } catch (Exception e) {
            view.setText("crypto failed: " + e);
        }
        // A root check whose path is assembled at runtime, as obfuscated apps do: the static scan finds no root
        // detection (MASTG-TEST-0324b), while a session sees the check and refutes that finding.
        boolean rooted = new File(String.join("/", "", "system", "xbin", "su")).exists();
        view.append("\nroot check: " + (rooted ? "rooted" : "not rooted"));
        // A session token kept in plain SharedPreferences (MASTG-TEST-0287), not EncryptedSharedPreferences.
        getSharedPreferences("session", MODE_PRIVATE).edit().putString("auth_token", "lab-token-0001").apply();
        view.append("\nsession token stored in plain SharedPreferences");
        // An export written to app-specific external storage (MASTG-TEST-0202).
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(new File(getExternalFilesDir(null), "export.txt"))) {
            out.write("lab export".getBytes(StandardCharsets.UTF_8));
            view.append("\nexport written to external storage");
        } catch (Exception e) {
            view.append("\nexport failed: " + e);
        }
        // A log appended to app-specific external storage through FileOutputStream(String, boolean), the append
        // overload (MASTG-TEST-0202). The probe should report it once, with append=true.
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(
                new File(getExternalFilesDir(null), "activity.log").getAbsolutePath(), true)) {
            out.write("lab launch\n".getBytes(StandardCharsets.UTF_8));
            view.append("\nlog appended on external storage");
        } catch (Exception e) {
            view.append("\nlog append failed: " + e);
        }
        // A WebView with file access on that loads a local page (MASTG-TEST-0252) and a cleartext URL
        // (MASTG-TEST-0233). It is not shown; the loads are what the probe sees.
        android.webkit.WebView web = new android.webkit.WebView(this);
        web.getSettings().setAllowFileAccess(true);
        File page = new File(getFilesDir(), "page.html");
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(page)) {
            out.write("<p>lab</p>".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            view.append("\npage failed: " + e);
        }
        web.loadUrl("file://" + page.getAbsolutePath());
        web.loadUrl("http://example.com/lab");
        setContentView(view);
    }
}
