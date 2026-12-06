package io.malimite.sample.wallet;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.ViewGroup;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Malimite Demo Wallet: one button per scenario, "Run all", and a log. Headless:
 * adb shell am start -n io.malimite.sample.wallet/.MainActivity --es scenario all   (or one scenario name)
 * Every scenario logs "MALIMITE_SAMPLE <scenario> <ok|fail> <detail>" with tag MalimiteSample.
 */
public class MainActivity extends Activity {
    static final String TAG = "MalimiteSample";
    static final String[] SCENARIOS = {"crypto", "storage", "root", "login", "apikey", "pinning", "webview", "ipc"};

    // One worker, so scenarios run in order and "Run all" never overlaps itself.
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView logView;
    private WebView web;
    private Scenarios scenarios;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        scenarios = new Scenarios(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 32, 32, 32);
        TextView title = new TextView(this);
        title.setText("Malimite Demo Wallet\nDeliberately insecure test app. Fake data only.");
        title.setTextSize(18);
        root.addView(title);
        for (String s : SCENARIOS) {
            Button b = new Button(this);
            b.setText(s);
            b.setOnClickListener(v -> run(s));
            root.addView(b);
        }
        Button all = new Button(this);
        all.setText("Run all");
        all.setOnClickListener(v -> run("all"));
        root.addView(all);

        web = new WebView(this);
        root.addView(web, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 400));
        logView = new TextView(this);
        logView.setTextColor(Color.DKGRAY);
        logView.setTextIsSelectable(true);
        root.addView(logView);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);
        setContentView(scroll);

        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handle(intent);
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }

    private void handle(Intent intent) {
        String scenario = intent == null ? null : intent.getStringExtra("scenario");
        if (scenario != null && !scenario.isEmpty()) run(scenario);
    }

    private void run(String name) {
        worker.execute(() -> {
            if (!"all".equals(name)) {
                runOne(name);
                return;
            }
            int ok = 0;
            for (String s : SCENARIOS) if (runOne(s)) ok++;
            report("all", ok == SCENARIOS.length, ok + "/" + SCENARIOS.length + " scenarios ok");
        });
    }

    /** Runs on the worker thread. */
    private boolean runOne(String name) {
        String detail;
        boolean ok;
        try {
            switch (name) {
                case "crypto": detail = scenarios.crypto(); break;
                case "storage": detail = scenarios.storage(); break;
                case "root": detail = scenarios.rootAndFrida(); break;
                case "login": detail = scenarios.login(); break;
                case "apikey": detail = scenarios.apiKeyInUrl(); break;
                case "pinning": detail = scenarios.pinning(); break;
                case "webview": detail = webview(); break;
                case "ipc": detail = scenarios.ipc(); break;
                default: throw new IllegalArgumentException("unknown scenario " + name);
            }
            ok = true;
        } catch (Throwable t) {
            ok = false;
            detail = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
        report(name, ok, detail);
        return ok;
    }

    void report(String scenario, boolean ok, String detail) {
        String line = "MALIMITE_SAMPLE " + scenario + " " + (ok ? "ok" : "fail") + " " + detail;
        if (ok) Log.i(TAG, line); else Log.w(TAG, line);
        main.post(() -> logView.append(line + "\n"));
    }

    /** Step lines use "<scenario>.<step>" so a harness matching the exact scenario token sees one result line. */
    void step(String scenario, String step, boolean ok, String detail) {
        report(scenario + "." + step, ok, detail);
    }

    /** WebView must be driven from the main thread; the worker waits for each step and spaces the loads out. */
    private String webview() throws Exception {
        // A lambda on purpose: JADX keeps lambda bodies in synthetic methods, and the static scan must still find
        // the WebView settings below (MASTG-TEST-0252, MASTG-TEST-0334) and report them under webview().
        onMain(() -> {
            WebSettings settings = web.getSettings();
            settings.setJavaScriptEnabled(true);
            settings.setAllowFileAccess(true);
            web.addJavascriptInterface(new WalletBridge(), "WalletBridge");
            web.setWebViewClient(new WebViewClient() {
                @Override
                public void onPageFinished(WebView view, String url) {
                    Log.i(TAG, "webview page finished " + url);
                }
            });
            // Offline receipt page written to private storage, then loaded through file:// (MASTG-TEST-0252).
            File receipt = new File(getFilesDir(), "receipt.html");
            try (FileOutputStream out = new FileOutputStream(receipt)) {
                out.write("<h3>Receipt</h3><script>document.write(WalletBridge.balance())</script>"
                        .getBytes(StandardCharsets.UTF_8));
            }
            web.loadUrl("file://" + receipt.getAbsolutePath());
        });
        Thread.sleep(1500);
        onMain(() -> web.loadData("<p>Promo: <b>0% fees</b> this week</p>", "text/html", "UTF-8"));
        Thread.sleep(1500);
        onMain(() -> web.loadUrl("https://example.org/"));
        Thread.sleep(3000);
        // Help pages over cleartext (MASTG-TEST-0233).
        onMain(() -> web.loadUrl("http://example.com/wallet/help"));
        Thread.sleep(3000);
        return "js on, bridge WalletBridge, loaded file://.../receipt.html, loadData, https://example.org/, "
                + "http://example.com/wallet/help";
    }

    interface UiStep {
        void run() throws Exception;
    }

    private void onMain(UiStep step) throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        Exception[] err = new Exception[1];
        main.post(() -> {
            try {
                step.run();
            } catch (Exception e) {
                err[0] = e;
            } finally {
                done.countDown();
            }
        });
        if (!done.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("main thread busy");
        if (err[0] != null) throw err[0];
    }

    /** Exposed to every page the WebView loads, including the cleartext one. */
    static class WalletBridge {
        @JavascriptInterface
        public String balance() {
            return "1337.00 DEMO";
        }
    }
}
