package io.github.majesgit.dualguard;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.Map;

/** A page that shows tunnels and can connect them. */
abstract class TunnelActivity extends Activity {
    private static final int ALLOW_VPN = 100;
    private static final String WANTED = "wanted", ASKED = "asked";

    final Handler handler = new Handler(Looper.getMainLooper());
    Profiles profiles;
    private static final String ON_DEMAND = "\n"; // in wanted, no profile has this name
    private String wanted; // until the user has allowed the VPN
    private String asked; // the profile for which this page has sent a code
    private AlertDialog dialog;

    /** Shows the current state. */
    abstract void refresh(Map<String, Status> status);

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        profiles = new Profiles(this);
        if (state != null) {
            wanted = state.getString(WANTED);
            asked = state.getString(ASKED);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(WANTED, wanted);
        state.putString(ASKED, asked);
    }

    /** Asks for a code if the profile needs one. */
    void connect(String name) {
        Intent ask = VpnService.prepare(this);
        if (ask != null) {
            wanted = name;
            startActivityForResult(ask, ALLOW_VPN);
            return;
        }
        Profiles.Info info = profiles.info(name);
        if (info == null) {
            return;
        }
        if (!info.needsCode()) {
            TunnelService.connect(this, name, "");
            return;
        }
        askForCode(name, null);
    }

    /** Calls onDemandAllowed, maybe after a question of Android. */
    void allowOnDemand() {
        Intent ask = VpnService.prepare(this);
        if (ask == null) {
            onDemandAllowed();
            return;
        }
        wanted = ON_DEMAND;
        startActivityForResult(ask, ALLOW_VPN);
    }

    void onDemandAllowed() {
    }

    void disconnect(String name) {
        TunnelService.disconnect(this, name);
    }

    private void askForCode(String name, String error) {
        if (dialog != null && dialog.isShowing()) {
            return;
        }
        EditText code = new EditText(this);
        code.setInputType(InputType.TYPE_CLASS_NUMBER);
        code.setContentDescription(getString(R.string.code_text));
        code.setHint("000000");
        code.setAutofillHints("2faAppOTPCode");
        code.setTextSize(24);
        code.setLetterSpacing(0.2f);
        LinearLayout box = Ui.column(this);
        box.setPadding(Ui.dp(this, 22), Ui.dp(this, 8), Ui.dp(this, 22), 0);
        box.addView(Ui.text(this, getString(R.string.code_text), 16, R.color.text_dim));
        box.addView(code, Ui.wide(this, 8));
        if (error != null) {
            TextView text = Ui.text(this, MainActivity.sentence(error), 14, R.color.bad);
            box.addView(text, Ui.wide(this, 4));
        }
        dialog = new AlertDialog.Builder(this).setTitle(getString(R.string.code_title, name)).setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.login_again, (d, which) -> login(name, code.getText().toString())).create();
        dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE);
        dialog.show();
        code.requestFocus();
        Button ok = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        ok.setEnabled(false);
        code.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                ok.setEnabled(s.toString().replace(" ", "").length() >= 6);
            }
        });
    }

    void login(String name, String code) {
        asked = name;
        TunnelService.connect(this, name, code);
        // For the message about the end of the session.
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 0);
        }
    }

    void message(int title, String text) {
        new AlertDialog.Builder(this).setTitle(title).setMessage(text).setPositiveButton(android.R.string.ok, null).show();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != ALLOW_VPN) {
            return;
        }
        String name = wanted;
        wanted = null;
        if (result == RESULT_OK && ON_DEMAND.equals(name)) {
            onDemandAllowed();
        } else if (result == RESULT_OK && name != null) {
            connect(name);
        } else {
            message(R.string.vpn_denied, "");
        }
        refreshNow();
    }

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refreshNow();
            handler.postDelayed(this, 1000);
        }
    };

    void refreshNow() {
        refresh(TunnelService.status());
        if (asked != null && TunnelService.busy(asked) == null) {
            String name = asked, error = TunnelService.error(name);
            asked = null;
            if (error != null) { // mostly a wrong code
                askForCode(name, error);
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        TunnelService.watch(this::refreshNow);
        tick.run(); // before the page appears
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(tick);
        TunnelService.watch(null);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (dialog != null) {
            dialog.dismiss();
        }
        super.onDestroy();
    }
}
