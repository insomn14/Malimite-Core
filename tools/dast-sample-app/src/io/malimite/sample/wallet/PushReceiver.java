package io.malimite.sample.wallet;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/** "Push" notifications from any app: exported and unprotected, extras used as they come. */
public class PushReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String title = intent.getStringExtra("title");
        String amount = intent.getStringExtra("amount");
        Log.i(MainActivity.TAG, "MALIMITE_SAMPLE ipc.push " + (title != null ? "ok" : "fail")
                + " title=" + title + " amount=" + amount);
    }
}
