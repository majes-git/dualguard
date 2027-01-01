package io.github.majesgit.dualguard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Log;

import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.github.majesgit.dualguard.core.mobile.Listener;
import io.github.majesgit.dualguard.core.mobile.Mobile;
import io.github.majesgit.dualguard.core.mobile.Settings;
import io.github.majesgit.dualguard.core.mobile.VPN;

/**
 * The one VPN that Android allows, with any number of tunnels in it. Whenever a tunnel comes or
 * goes, a new interface replaces the old one.
 */
public class TunnelService extends VpnService implements Listener {
    static final String LOGIN = "login"; // extra for MainActivity with the name of a profile
    private static final String TAG = "DualGuard";
    private static final String CONNECT = "connect", DISCONNECT = "disconnect";

    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final Map<String, Boolean> busy = new ConcurrentHashMap<>();
    private static final Map<String, String> errors = new ConcurrentHashMap<>();
    private static volatile VPN vpn; // null without a tunnel
    private static Runnable watcher; // only on the main thread

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private ConnectivityManager.NetworkCallback network;
    private VPN own; // not the one of the next service, if that exists already

    /** code is for a profile with a second factor, or empty. */
    static void connect(Context context, String name, String code) {
        send(context, CONNECT, name, code);
    }

    static void disconnect(Context context, String name) {
        send(context, DISCONNECT, name, "");
    }

    private static void send(Context context, String action, String name, String code) {
        errors.remove(name);
        busy.put(name, CONNECT.equals(action));
        context.startService(new Intent(context, TunnelService.class).setAction(action)
                .putExtra("name", name).putExtra("code", code));
        changed();
    }

    /** The tunnels by name. */
    static Map<String, Status> status() {
        VPN current = vpn;
        try {
            return Status.parse(current == null ? "[]" : current.status());
        } catch (Exception e) {
            return Map.of();
        }
    }

    /** True while the tunnel of a profile starts, false while it ends, or null. */
    static Boolean busy(String name) {
        return busy.get(name);
    }

    /** Why the last attempt for a profile did not work, or null. */
    static String error(String name) {
        return errors.get(name);
    }

    static void forgetError(String name) {
        errors.remove(name);
    }

    /** Calls r on the main thread after every change, until the next call. */
    static void watch(Runnable r) {
        watcher = r;
    }

    private static void changed() {
        main.post(() -> {
            if (watcher != null) {
                watcher.run();
            }
        });
    }

    static String translate(String message) {
        return message == null ? "" : Mobile.translate(Locale.getDefault().getLanguage(), message);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        notifications().createNotificationChannel(new NotificationChannel(
                LOGIN, getString(R.string.channel_login), NotificationManager.IMPORTANCE_HIGH));
        // The callback for the default network would also tell about the VPN itself.
        network = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network n) {
                networkChanged();
            }

            @Override
            public void onLost(Network n) {
                networkChanged();
            }
        };
        getSystemService(ConnectivityManager.class).registerNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), network, main);
    }

    /** Runs on the main thread. One change can cause several calls. */
    private void networkChanged() {
        main.removeCallbacks(tellServers);
        main.postDelayed(tellServers, 500);
    }

    private final Runnable tellServers = () -> worker.execute(() -> {
        if (own != null) {
            Log.i(TAG, "the network has changed");
            own.networkChanged();
        }
    });

    private NotificationManager notifications() {
        return getSystemService(NotificationManager.class);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? null : intent.getAction();
        if (CONNECT.equals(action) || DISCONNECT.equals(action)) {
            String name = intent.getStringExtra("name"), code = intent.getStringExtra("code");
            worker.execute(() -> change(CONNECT.equals(action), name, code, id));
        } else if (vpn == null) {
            stopSelf(id);
        }
        return START_NOT_STICKY;
    }

    private void change(boolean connect, String name, String code, int id) {
        try {
            if (vpn == null) {
                if (!connect) {
                    return;
                }
                own = vpn = new VPN(new SystemResolver(), this);
            }
            if (connect) {
                Profiles profiles = new Profiles(this);
                String updated = vpn.connect(profiles.read(name), code);
                if (!updated.isEmpty()) {
                    profiles.write(name, updated);
                }
            } else {
                vpn.disconnect(name);
            }
            notifications().cancel(name, 1);
            try {
                update();
            } catch (Exception e) {
                if (connect) {
                    vpn.disconnect(name);
                }
                throw e;
            }
            Log.i(TAG, (connect ? "connected " : "disconnected ") + name);
        } catch (Exception e) {
            Log.e(TAG, (connect ? "connecting " : "disconnecting ") + name, e);
            errors.put(name, translate(e.getMessage()));
        } finally {
            if (vpn != null && vpn.settings() == null) {
                end();
            }
            if (vpn == null) {
                stopSelf(id); // does nothing if there is a newer order
            }
            busy.remove(name);
            changed();
        }
    }

    /** From Go, when a session has ended. */
    @Override
    public void loginRequired(String name, String reason) {
        Log.i(TAG, "login required " + name + ": " + reason);
        PendingIntent open = PendingIntent.getActivity(this, name.hashCode(),
                new Intent(this, MainActivity.class).putExtra(LOGIN, name),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        notifications().notify(name, 1, new Notification.Builder(this, LOGIN)
                .setSmallIcon(R.drawable.icon).setColor(getColor(R.color.accent))
                .setContentTitle(getString(R.string.notify_login, name)).setContentText(translate(reason))
                .setContentIntent(open).setAutoCancel(true).build());
        changed();
    }

    private void update() throws Exception {
        Settings s = vpn.settings();
        if (s == null) {
            return; // change ends the VPN
        }
        Builder b = new Builder().setSession(getString(R.string.app_name)).setMtu((int) s.getMTU())
                .addDnsServer(s.getDNS()).setMetered(false)
                .setConfigureIntent(PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE))
                // The encrypted packets and the DNS queries for other names go beside the VPN.
                .addDisallowedApplication(getPackageName());
        for (String a : s.getAddresses().split("\n")) {
            b.addAddress(address(a), length(a));
        }
        for (String r : s.getRoutes().split("\n")) {
            b.addRoute(address(r), length(r));
        }
        if (!s.getFull()) {
            // Otherwise, Android blocks IPv6 if no tunnel has it.
            b.allowFamily(OsConstants.AF_INET).allowFamily(OsConstants.AF_INET6);
        }
        ParcelFileDescriptor device = b.establish();
        if (device == null) {
            throw new IllegalStateException("the VPN is not allowed");
        }
        vpn.setDevice(device.detachFd());
    }

    private static String address(String prefix) {
        return prefix.substring(0, prefix.indexOf('/'));
    }

    private static int length(String prefix) {
        return Integer.parseInt(prefix.substring(prefix.indexOf('/') + 1));
    }

    private void end() {
        if (own == null) {
            return;
        }
        if (vpn == own) {
            vpn = null;
        }
        own.close();
        own = null;
    }

    /** Another app took over, or the user has ended the VPN in the settings. */
    @Override
    public void onRevoke() {
        worker.execute(() -> {
            for (String name : status().keySet()) {
                errors.put(name, getString(R.string.vpn_taken));
                notifications().cancel(name, 1);
            }
            end();
            changed();
            stopSelf();
        });
    }

    @Override
    public void onDestroy() {
        getSystemService(ConnectivityManager.class).unregisterNetworkCallback(network);
        main.removeCallbacks(tellServers);
        worker.execute(this::end);
        worker.shutdown();
        super.onDestroy();
    }
}
