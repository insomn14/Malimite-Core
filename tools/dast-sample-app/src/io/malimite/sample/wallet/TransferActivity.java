package io.malimite.sample.wallet;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.widget.TextView;

/**
 * Handles malimitewallet://transfer?to=..&amount=.. from any app. It trusts the link as is: no validation, no
 * confirmation of the payee (the weakness behind MASTG-TEST-0394). Opened by the app's own "ipc" scenario, it
 * closes itself after a moment so a headless run can continue.
 */
public class TransferActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Uri data = getIntent().getData();
        String to = data == null ? null : data.getQueryParameter("to");
        String amount = data == null ? null : data.getQueryParameter("amount");
        String line = "MALIMITE_SAMPLE ipc.deeplink " + (to != null && amount != null ? "ok" : "fail")
                + " transfer to=" + to + " amount=" + amount;
        Log.i(MainActivity.TAG, line);
        TextView view = new TextView(this);
        view.setPadding(32, 32, 32, 32);
        view.setText("Send " + amount + " DEMO to " + to + "?\n(demo only, nothing is sent)");
        setContentView(view);
        if (getIntent().getBooleanExtra("from_app", false)) {
            new Handler(Looper.getMainLooper()).postDelayed(this::finish, 1500);
        }
    }
}
