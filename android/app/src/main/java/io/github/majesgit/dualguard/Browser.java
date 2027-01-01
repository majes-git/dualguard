package io.github.majesgit.dualguard;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;

/** Pages of the server for passkeys. They need a browser, because it knows the passkeys. */
final class Browser {
    private Browser() {
    }

    /** Opens the page above this activity, if the browser can do that. */
    static void open(Activity a, String url) {
        Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        Bundle extras = new Bundle();
        extras.putBinder("android.support.customtabs.extra.SESSION", null); // asks for a custom tab
        if ((a.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            Log.i("DualGuard", "opening " + url); // for test/android.sh
        }
        a.startActivity(i.putExtras(extras));
    }

    /** Closes the page again. */
    static void close(Activity a) {
        a.startActivity(new Intent(a, a.getClass()).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
    }
}
