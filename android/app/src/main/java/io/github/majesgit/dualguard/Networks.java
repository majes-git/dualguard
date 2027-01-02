package io.github.majesgit.dualguard;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;

import java.util.HashMap;
import java.util.Map;

import io.github.majesgit.dualguard.core.mobile.Mobile;

/**
 * Watches the networks below the VPN. The callback for the default network would also tell about
 * the VPN itself. Everything here runs on the thread of the handler.
 */
final class Networks {
    interface Listener {
        /** A network came or went. */
        void changed();

        /** The one that the system uses. kind is one of those for OnDemand in Go. */
        void current(String kind, String name, String id);
    }

    private final Context context;
    private final Listener listener;
    private final Map<Network, NetworkCapabilities> all = new HashMap<>();
    private final Runnable look = this::look;
    private final Handler handler;
    private ConnectivityManager.NetworkCallback callback;

    Networks(Context context, Handler handler, Listener listener) {
        this.context = context;
        this.handler = handler;
        this.listener = listener;
    }

    private final class Callback {
        void available() {
            listener.changed();
        }

        void capabilities(Network n, NetworkCapabilities c) {
            all.put(n, c);
            lookSoon();
        }

        void lost(Network n) {
            all.remove(n);
            listener.changed();
            lookSoon();
        }
    }

    /** Also starts again, because Android tells the name of a WLAN only after a new permission. */
    void start() {
        stop();
        Callback to = new Callback();
        callback = Build.VERSION.SDK_INT >= 31
                ? new ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            @Override
            public void onAvailable(Network n) {
                to.available();
            }

            @Override
            public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
                to.capabilities(n, c);
            }

            @Override
            public void onLost(Network n) {
                to.lost(n);
            }
        } : new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network n) {
                to.available();
            }

            @Override
            public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
                to.capabilities(n, c);
            }

            @Override
            public void onLost(Network n) {
                to.lost(n);
            }
        };
        manager().registerNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback, handler);
        lookSoon();
    }

    void stop() {
        handler.removeCallbacks(look);
        all.clear();
        if (callback != null) {
            manager().unregisterNetworkCallback(callback);
            callback = null;
        }
    }

    private ConnectivityManager manager() {
        return context.getSystemService(ConnectivityManager.class);
    }

    /** A change comes in several steps, for example a WLAN before the system knows if it works. */
    private void lookSoon() {
        handler.removeCallbacks(look);
        handler.postDelayed(look, 1000);
    }

    private void look() {
        Network best = null;
        int most = -1;
        for (Map.Entry<Network, NetworkCapabilities> e : all.entrySet()) {
            NetworkCapabilities c = e.getValue();
            int rank = (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 10 : 0)
                    + (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? 1 : c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? 0 : 2);
            if (rank > most) {
                most = rank;
                best = e.getKey();
            }
        }
        if (best == null) {
            listener.current(Mobile.Offline, "", "");
            return;
        }
        NetworkCapabilities c = all.get(best);
        String id = Long.toString(best.getNetworkHandle());
        if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            listener.current(Mobile.WLAN, name(c), id);
        } else if (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            listener.current(Mobile.MobileData, "", "");
        } else {
            listener.current(Mobile.OtherKind, "", id);
        }
    }

    @SuppressWarnings("deprecation") // there is no other way before Android 12
    private String name(NetworkCapabilities c) {
        WifiInfo info = Build.VERSION.SDK_INT >= 31
                ? c.getTransportInfo() instanceof WifiInfo w ? w : null
                : context.getSystemService(WifiManager.class).getConnectionInfo();
        String name = info == null ? null : info.getSSID();
        if (name == null || name.equals(WifiManager.UNKNOWN_SSID)) {
            return "";
        }
        // Names that are no text come without quotes, in hexadecimal digits.
        return name.length() > 1 && name.startsWith("\"") && name.endsWith("\"") ? name.substring(1, name.length() - 1) : name;
    }

    /** Whether Android tells the names of WLANs to the app, even while it is not on the screen. */
    static boolean namesAllowed(Context c) {
        return granted(c, Manifest.permission.ACCESS_FINE_LOCATION) && granted(c, Manifest.permission.ACCESS_BACKGROUND_LOCATION);
    }

    static boolean granted(Context c, String permission) {
        return c.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
    }

    /** Without the location, Android hides the names in spite of the permission. */
    static boolean locationOn(Context c) {
        return c.getSystemService(LocationManager.class).isLocationEnabled();
    }
}
