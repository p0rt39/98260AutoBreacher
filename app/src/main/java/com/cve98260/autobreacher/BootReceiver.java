package com.cve98260.autobreacher;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

public final class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "98260AutoBreacher";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_USER_UNLOCKED.equals(action)
                && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)
                && !"com.cve98260.autobreacher.START_AUTOROOT".equals(action)) {
            return;
        }
        if (!AppState.isAutoEnabled(context) || !AppState.isChannelInstalled(context)) {
            return;
        }
        try {
            Intent service = new Intent(context, AutoRootService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(service);
            } else {
                context.startService(service);
            }
            Log.i(TAG, "AutoRootService requested by " + action);
        } catch (Throwable t) {
            Log.e(TAG, "could not start AutoRootService", t);
        }
    }
}
