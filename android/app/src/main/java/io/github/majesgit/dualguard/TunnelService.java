package io.github.majesgit.dualguard;

import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.github.majesgit.dualguard.core.mobile.Settings;
import io.github.majesgit.dualguard.core.mobile.VPN;

/**
 * The one VPN that Android allows, with any number of tunnels in it. Whenever a tunnel comes or
 * goes, a new interface replaces the old one.
 */
public class TunnelService extends VpnService {
    private static final String TAG = "DualGuard";
    private static final String CONNECT = "connect", DISCONNECT = "disconnect";

    private static volatile VPN vpn; // null without a tunnel
    private static volatile String error = "";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    static void connect(Context context, String name) {
        send(context, CONNECT, name);
    }

    static void disconnect(Context context, String name) {
        send(context, DISCONNECT, name);
    }

    private static void send(Context context, String action, String name) {
        context.startService(new Intent(context, TunnelService.class).setAction(action).putExtra("name", name));
    }

    /** See VPN.status in Go. */
    static String status() {
        VPN current = vpn;
        try {
            return current == null ? "" : current.status();
        } catch (Exception e) {
            return "";
        }
    }

    static String error() {
        return error;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? null : intent.getAction();
        if (CONNECT.equals(action) || DISCONNECT.equals(action)) {
            String name = intent.getStringExtra("name");
            worker.execute(() -> change(CONNECT.equals(action), name));
        } else if (vpn == null) {
            stopSelf(id);
        }
        return START_NOT_STICKY;
    }

    private void change(boolean connect, String name) {
        error = "";
        try {
            if (vpn == null) {
                if (!connect) {
                    return;
                }
                vpn = new VPN(new SystemResolver());
            }
            if (connect) {
                vpn.connect(new Profiles(this).read(name));
            } else {
                vpn.disconnect(name);
            }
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
            error = name + ": " + e.getMessage();
        }
        if (vpn != null && vpn.settings() == null) {
            end();
            stopSelf();
        }
    }

    private void update() throws Exception {
        Settings s = vpn.settings();
        if (s == null) {
            return; // change ends the VPN
        }
        Builder b = new Builder().setSession(getString(R.string.app_name)).setMtu((int) s.getMTU())
                .addDnsServer(s.getDNS()).setMetered(false)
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
        VPN old = vpn;
        vpn = null;
        if (old != null) {
            old.close();
        }
    }

    /** Another app took over, or the user has ended the VPN in the settings. */
    @Override
    public void onRevoke() {
        worker.execute(() -> {
            end();
            stopSelf();
        });
    }

    @Override
    public void onDestroy() {
        worker.execute(this::end);
        worker.shutdown();
        super.onDestroy();
    }
}
