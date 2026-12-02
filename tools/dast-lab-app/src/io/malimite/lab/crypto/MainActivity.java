package io.malimite.lab.crypto;

import android.app.Activity;
import android.os.Bundle;
import android.util.Base64;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * Each launch encrypts once with ECB mode and a hardcoded key, both on purpose (MASTG-TEST-0221 and
 * MASTG-TEST-0212), so the static scan has a finding and a dynamic session can confirm it at runtime.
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
        setContentView(view);
    }
}
