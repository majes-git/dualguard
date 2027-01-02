package io.github.majesgit.dualguard;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.format.Formatter;
import android.util.Base64;
import android.util.Log;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** One switch for each profile. This is only for the prototype. */
public class MainActivity extends Activity {
    private static final String TAG = "DualGuard";
    private static final int ALLOW_VPN = 1;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Map<String, TextView> states = new HashMap<>();
    private final Map<String, Switch> switches = new HashMap<>();
    private final Set<String> waiting = new HashSet<>();
    private Profiles profiles;
    private LinearLayout list;
    private TextView message;
    private String wanted; // until the user has allowed the VPN

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        profiles = new Profiles(this);

        EditText text = new EditText(this);
        text.setHint(R.string.hint);
        text.setMinLines(3);
        text.setMaxLines(6);
        Button add = new Button(this);
        add.setText(R.string.add);
        add.setOnClickListener(v -> {
            importText(text.getText().toString());
            text.setText("");
        });
        message = new TextView(this);
        list = column();

        LinearLayout all = column();
        int space = (int) (16 * getResources().getDisplayMetrics().density);
        all.setPadding(space, space, space, space);
        all.addView(list);
        all.addView(text);
        all.addView(add);
        all.addView(message);
        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        scroll.addView(all);
        setContentView(scroll);

        showProfiles();
        if (state == null) {
            onTestIntent(getIntent());
        }
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private void showProfiles() {
        list.removeAllViews();
        states.clear();
        switches.clear();
        for (String name : profiles.names()) {
            Switch s = new Switch(this);
            s.setText(name);
            s.setTextSize(18);
            s.setOnClickListener(v -> {
                if (s.isChecked()) {
                    connect(name);
                } else {
                    TunnelService.disconnect(this, name);
                }
            });
            s.setOnLongClickListener(v -> {
                if (!s.isChecked()) {
                    new android.app.AlertDialog.Builder(this).setTitle(name)
                            .setNegativeButton(android.R.string.cancel, null)
                            .setPositiveButton(R.string.remove, (d, which) -> {
                                profiles.remove(name);
                                showProfiles();
                            }).show();
                }
                return true;
            });
            TextView state = new TextView(this);
            list.addView(s);
            list.addView(state);
            switches.put(name, s);
            states.put(name, state);
        }
        showStatus();
    }

    private void importText(String text) {
        message.setText(R.string.importing);
        new Thread(() -> {
            String result = "";
            try {
                Log.i(TAG, "imported " + profiles.add(text));
            } catch (Exception e) {
                Log.e(TAG, "import", e);
                result = e.getMessage();
            }
            String shown = result;
            runOnUiThread(() -> {
                message.setText(shown);
                showProfiles();
            });
        }).start();
    }

    private void connect(String name) {
        Intent ask = VpnService.prepare(this);
        if (ask != null) {
            wanted = name;
            startActivityForResult(ask, ALLOW_VPN);
            return;
        }
        waiting.add(name);
        message.setText("");
        TunnelService.connect(this, name);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == ALLOW_VPN && result == RESULT_OK && wanted != null) {
            connect(wanted);
        }
        wanted = null;
    }

    private final Runnable refresh = new Runnable() {
        @Override
        public void run() {
            showStatus();
            handler.postDelayed(this, 1000);
        }
    };

    private void showStatus() {
        Map<String, String[]> connected = new HashMap<>();
        for (String line : TunnelService.status().split("\n")) {
            String[] fields = line.split("\t");
            if (fields.length == 4) {
                connected.put(fields[0], fields);
            }
        }
        String error = TunnelService.error();
        if (!error.isEmpty()) {
            message.setText(error);
            waiting.clear();
        }
        states.forEach((name, view) -> {
            String[] f = connected.get(name);
            if (f != null) {
                waiting.remove(name);
            }
            boolean pending = waiting.contains(name) || f != null && f[1].equals("-1");
            switches.get(name).setChecked(f != null || pending);
            if (pending) {
                view.setText(R.string.waiting);
            } else if (f == null) {
                view.setText(R.string.off);
            } else {
                view.setText(getString(R.string.on, Long.parseLong(f[1]),
                        Formatter.formatFileSize(this, Long.parseLong(f[2])),
                        Formatter.formatFileSize(this, Long.parseLong(f[3]))));
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(refresh);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refresh);
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        onTestIntent(intent);
    }

    /** For test/android.sh. Other apps could send this too, so it works only in a debug build. */
    private void onTestIntent(Intent intent) {
        if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            return;
        }
        String text = intent.getStringExtra("import"), on = intent.getStringExtra("connect"), off = intent.getStringExtra("disconnect");
        if (text != null) {
            importText(new String(Base64.decode(text, Base64.DEFAULT), StandardCharsets.UTF_8));
        }
        if (on != null) {
            connect(on);
        }
        if (off != null) {
            TunnelService.disconnect(this, off);
        }
    }
}
