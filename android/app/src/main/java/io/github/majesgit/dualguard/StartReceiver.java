package io.github.majesgit.dualguard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/** Watches the network again after a restart of the device or an update of the app. */
public class StartReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if ((Intent.ACTION_BOOT_COMPLETED.equals(action) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action))
                && !new Rules(context).isEmpty() && TunnelService.allowed(context)) {
            Log.i("DualGuard", "on demand: starting after " + action);
            context.startForegroundService(new Intent(context, TunnelService.class));
        }
    }
}
