package io.github.majesgit.dualguard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Log;

import java.io.IOException;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.majesgit.dualguard.core.mobile.KeyAnswer;
import io.github.majesgit.dualguard.core.mobile.KnownKeys;
import io.github.majesgit.dualguard.core.mobile.Listener;
import io.github.majesgit.dualguard.core.mobile.Mobile;
import io.github.majesgit.dualguard.core.mobile.OnDemand;
import io.github.majesgit.dualguard.core.mobile.Order;
import io.github.majesgit.dualguard.core.mobile.Passkey;
import io.github.majesgit.dualguard.core.mobile.Settings;
import io.github.majesgit.dualguard.core.mobile.VPN;

/**
 * The one VPN that Android allows, with any number of tunnels in it. Whenever a tunnel comes or
 * goes, a new interface replaces the old one. While a profile connects on demand, the service runs all
 * the time and watches the network.
 */
public class TunnelService extends VpnService implements Listener {
    static final String LOGIN = "login"; // extra for MainActivity with the name of a profile
    private static final String TAG = "DualGuard";
    private static final String CONNECT = "connect", DISCONNECT = "disconnect";
    private static final String WATCH = "watch"; // channel of the notification for the service
    private static final int WATCHING = 2;
    private static final String RUNNING = "running"; // the tunnels to restore after a restart

    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final Map<String, Boolean> busy = new ConcurrentHashMap<>();
    private static final Map<String, String> errors = new ConcurrentHashMap<>();
    private static final Map<String, Login> logins = new ConcurrentHashMap<>();
    private static volatile Passkey browser; // the login that waits for the browser, or null
    private static final OnDemand onDemand = new OnDemand();
    private static final AtomicInteger orders = new AtomicInteger(); // of the user, which are not done yet
    private static volatile VPN vpn; // null without a tunnel
    private static volatile String itself; // the profile that connects by itself right now
    private static volatile boolean aborted; // that attempt, for the user or another network
    private static volatile boolean taken; // by another VPN, until the user comes back
    private static volatile String wlan = ""; // name of the current one, if known
    private static Runnable watcher; // only on the main thread

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Networks networks;
    private boolean watching; // the service has a notification, only on the main thread
    private VPN own; // not the one of the next service, if that exists already

    /** code is for a profile with a second factor, or empty. */
    static void connect(Context context, String name, String code) {
        send(context, CONNECT, name, code);
    }

    /** A login with something else than a code. Returns what VPN.connect does. */
    interface Login {
        String connect(VPN vpn, String profile) throws Exception;
    }

    static void connect(Context context, String name, Login login) {
        logins.put(name, login);
        send(context, CONNECT, name, "");
    }

    /** Waits for the server. key has to be new, see Fingerprint. */
    static void addKey(String name, String code, byte[] key) throws Exception {
        VPN current = vpn;
        if (current == null) {
            throw new IllegalStateException(name + " is not connected");
        }
        current.register(name, code, key, Build.MANUFACTURER + " " + Build.MODEL);
        Log.i(TAG, "added a fingerprint for " + name);
    }

    /** Waits for the server. Returns what a new security key needs. */
    static KnownKeys knownKeys(String name) throws Exception {
        VPN current = vpn;
        if (current == null) {
            throw new IllegalStateException(name + " is not connected");
        }
        return current.knownKeys(name);
    }

    /** Waits for the server. */
    static void addSecurityKey(String name, String code, KeyAnswer key) throws Exception {
        VPN current = vpn;
        if (current == null) {
            throw new IllegalStateException(name + " is not connected");
        }
        current.registerKey(name, code, key, Build.MANUFACTURER + " " + Build.MODEL);
        Log.i(TAG, "added a security key for " + name);
    }

    /** Waits for the server and returns the page that adds a passkey. */
    static String passkeyPage(String name, String code) throws Exception {
        VPN current = vpn;
        if (current == null) {
            throw new IllegalStateException(name + " is not connected");
        }
        return current.passkeyPage(name, code);
    }

    /**
     * Keeps the app awake while the browser is in front. Otherwise Android could stop it, and the
     * browser would not reach it. null means that this is over.
     */
    static void waitsFor(Context context, Passkey passkey) {
        browser = passkey;
        context.startService(new Intent(context, TunnelService.class));
    }

    /** For a user who comes back from the browser without a login. */
    static void cancelBrowser(Passkey passkey) {
        if (passkey != null && passkey == browser) {
            passkey.cancel();
        }
    }

    static Passkey browser() {
        return browser;
    }

    /** While the app gets ready to log in, before connect. */
    static void prepares(String name, boolean now) {
        if (now) {
            errors.remove(name);
            busy.put(name, true);
        } else {
            busy.remove(name);
        }
        changed();
    }

    static void failed(String name, String error) {
        errors.put(name, error);
        changed();
    }

    static void disconnect(Context context, String name) {
        send(context, DISCONNECT, name, "");
    }

    private static void send(Context context, String action, String name, String code) {
        errors.remove(name);
        taken = false;
        busy.put(name, CONNECT.equals(action));
        orders.incrementAndGet();
        abort();
        context.startService(new Intent(context, TunnelService.class).setAction(action)
                .putExtra("name", name).putExtra("code", code));
        changed();
    }

    /** An attempt on demand can take a minute, and the user should not have to wait for it. */
    private static void abort() {
        VPN current = vpn;
        if (itself != null && current != null) {
            aborted = true;
            current.abort();
        }
    }

    /** Applies the rules, and starts the service if it is needed for them. */
    static void applyRules(Context context) {
        taken = false;
        if (vpn != null || onDemand.active() || !new Rules(context).isEmpty() && allowed(context)) {
            context.startService(new Intent(context, TunnelService.class));
        }
    }

    /** Before the change of the files. */
    static void renamed(String old, String name) {
        onDemand.rename(old, name);
    }

    /**
     * Whether the app may be the VPN now. Asking Android ends the VPN of another app, so this looks
     * for one first.
     */
    static boolean allowed(Context context) {
        if (vpn == null) {
            ConnectivityManager m = context.getSystemService(ConnectivityManager.class);
            for (Network n : m.getAllNetworks()) {
                NetworkCapabilities c = m.getNetworkCapabilities(n);
                if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    return false;
                }
            }
        }
        return prepare(context) == null;
    }

    /** The name of the current WLAN, or empty if it is not known. */
    static String wlan() {
        return wlan;
    }

    /** True while a profile connects by itself, which the user can end. */
    static boolean endable(String name) {
        return name.equals(itself);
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
        notifications().createNotificationChannel(new NotificationChannel(
                WATCH, getString(R.string.on_demand), NotificationManager.IMPORTANCE_MIN));
        networks = new Networks(this, main, new Networks.Listener() {
            @Override
            public void changed() {
                networkChanged();
            }

            @Override
            public void current(String kind, String name, String id) {
                wlan = name;
                if (onDemand.network(kind, name, id)) {
                    Log.i(TAG, "on demand: network " + (kind.isEmpty() ? "none" : kind) + (name.isEmpty() ? "" : ", name known"));
                    abort();
                }
                worker.execute(TunnelService.this::followOrders);
            }
        });
        networks.start();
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
        boolean order = CONNECT.equals(action) || DISCONNECT.equals(action);
        Rules rules = new Rules(this);
        try {
            onDemand.setRules(rules.text());
        } catch (Exception e) {
            Log.e(TAG, "on demand", e);
        }
        if (SERVICE_INTERFACE.equals(action)) { // "Always-on VPN", for example after a restart
            Log.i(TAG, "started by the system");
            restore(rules);
        }
        if (!order) {
            networks.start(); // there may be a new permission for the name of the WLAN
        }
        showWatching();
        if (order) {
            String name = intent.getStringExtra("name"), code = intent.getStringExtra("code");
            worker.execute(() -> {
                try {
                    change(CONNECT.equals(action), name, code, false);
                } finally {
                    orders.decrementAndGet();
                }
            });
        }
        worker.execute(() -> {
            followOrders();
            if (vpn == null && !watches()) {
                stopSelf(id); // does nothing if there is a newer order
            }
        });
        return onDemand.active() ? START_STICKY : START_NOT_STICKY;
    }

    private static boolean watches() {
        return onDemand.active() && !taken || browser != null;
    }

    /** What ran before the restart. Profiles with a code need the user. */
    private void restore(Rules rules) {
        Profiles profiles = new Profiles(this);
        for (String name : state().getStringSet(RUNNING, Set.of())) {
            Profiles.Info info = profiles.info(name);
            if (info != null && !info.needsCode() && rules.get(name) == null) {
                onDemand.restore(name);
            }
        }
    }

    private SharedPreferences state() {
        return getSharedPreferences("state", MODE_PRIVATE);
    }

    /** Android ends a service without a notification after a while. Runs on the main thread. */
    private void showWatching() {
        if (!watches()) {
            if (watching) {
                watching = false;
                stopForeground(STOP_FOREGROUND_REMOVE);
            }
            return;
        }
        Set<String> running = new TreeSet<>(status().keySet());
        Notification n = new Notification.Builder(this, WATCH)
                .setSmallIcon(R.drawable.icon).setColor(getColor(R.color.accent)).setOngoing(true).setShowWhen(false)
                .setContentTitle(getString(browser != null ? R.string.passkey_waits : R.string.watching))
                .setContentText(running.isEmpty() ? getString(R.string.state_off)
                        : getString(R.string.watching_connected, String.join(", ", running)))
                .setContentIntent(openApp()).build();
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(WATCHING, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
            } else {
                startForeground(WATCHING, n);
            }
            watching = true;
        } catch (RuntimeException e) { // it goes on without a notification, as long as Android lets it
            Log.e(TAG, "on demand: no notification", e);
        }
    }

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
    }

    private final Runnable lookAgain = () -> worker.execute(this::followOrders);

    /** Connects and disconnects on demand until there is nothing to do. Runs in the worker. */
    private void followOrders() {
        Order order;
        while (orders.get() == 0 && !taken && (order = onDemand.next()) != null) {
            if (order.getConnect() && !allowed(this)) {
                Log.i(TAG, "on demand: another app is the VPN, or the user has not allowed this one");
                onDemand.failed(order.getName());
                continue;
            }
            Log.i(TAG, "on demand: " + (order.getConnect() ? "connecting " : "disconnecting ") + order.getName());
            change(order.getConnect(), order.getName(), "", true);
        }
        long wait = onDemand.pause();
        main.removeCallbacks(lookAgain);
        if (wait >= 0 && !taken) {
            main.postDelayed(lookAgain, wait);
        }
    }

    private void change(boolean connect, String name, String code, boolean byItself) {
        try {
            if (byItself) {
                aborted = false;
                busy.put(name, connect);
                itself = connect ? name : null;
                changed();
            }
            if (!connect) {
                onDemand.stopped(name, byItself);
                if (!status().containsKey(name)) { // it was still connecting by itself
                    return;
                }
            }
            if (vpn == null) {
                own = vpn = new VPN(new SystemResolver(), this);
            }
            if (connect) {
                Profiles profiles = new Profiles(this);
                Login login = logins.remove(name);
                String updated = login == null && code.isEmpty() ? vpn.connectStored(profiles.read(name), profiles.settings(name))
                        : login == null ? vpn.connect(profiles.read(name), code) : login.connect(vpn, profiles.read(name));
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
            if (connect) {
                onDemand.started(name, byItself);
                errors.remove(name);
            }
            remember(name, connect);
            Log.i(TAG, (connect ? "connected " : "disconnected ") + name);
        } catch (Exception e) {
            Log.e(TAG, (connect ? "connecting " : "disconnecting ") + name, e);
            if (byItself && aborted) {
                return;
            }
            errors.put(name, translate(e.getMessage()));
            if (byItself) {
                onDemand.failed(name);
            }
        } finally {
            itself = null;
            if (vpn != null && vpn.settings() == null) {
                end();
            }
            busy.remove(name);
            main.post(this::showWatching);
            changed();
        }
    }

    private void remember(String name, boolean runs) {
        Set<String> names = new HashSet<>(state().getStringSet(RUNNING, Set.of()));
        if (runs ? names.add(name) : names.remove(name)) {
            state().edit().putStringSet(RUNNING, names).apply();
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

    /** From Go, for a Basic profile. */
    @Override
    public void settingsChanged(String name, String settings, boolean apply) {
        Log.i(TAG, "settings from the server of " + name + (apply ? ", changed" : ""));
        Profiles profiles = new Profiles(this);
        try {
            profiles.writeSettings(name, settings);
        } catch (IOException e) {
            Log.e(TAG, "settings of " + name, e);
        }
        try {
            if (apply) {
                worker.execute(() -> applySettings(profiles, name, settings));
            }
        } catch (RejectedExecutionException e) { // the service ends right now
            Log.i(TAG, "new settings for " + name + " come too late");
        }
    }

    private void applySettings(Profiles profiles, String name, String settings) {
        try {
            if (vpn == null) {
                return;
            }
            String updated = vpn.apply(profiles.read(name), settings);
            if (!updated.isEmpty()) {
                profiles.write(name, updated);
            }
            update();
            Log.i(TAG, "new settings for " + name);
        } catch (Exception e) { // like a tunnel that has ended meanwhile
            Log.e(TAG, "new settings for " + name, e);
        }
        changed();
    }

    private void update() throws Exception {
        Settings s = vpn.settings();
        if (s == null) {
            return; // change ends the VPN
        }
        Builder b = new Builder().setSession(getString(R.string.app_name)).setMtu((int) s.getMTU())
                .addDnsServer(s.getDNS()).setMetered(false)
                .setConfigureIntent(openApp())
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
            for (String name : status().keySet()) {
                onDemand.stopped(name, true);
            }
            vpn = null;
        }
        own.close();
        own = null;
    }

    /** Another app took over, or the user has ended the VPN in the settings. */
    @Override
    public void onRevoke() {
        worker.execute(() -> {
            taken = true;
            for (String name : status().keySet()) {
                errors.put(name, getString(R.string.vpn_taken));
                notifications().cancel(name, 1);
            }
            end();
            main.post(this::showWatching);
            changed();
            stopSelf();
        });
    }

    @Override
    public void onDestroy() {
        networks.stop();
        main.removeCallbacks(lookAgain);
        main.removeCallbacks(tellServers);
        worker.execute(this::end);
        worker.shutdown();
        super.onDestroy();
    }
}
