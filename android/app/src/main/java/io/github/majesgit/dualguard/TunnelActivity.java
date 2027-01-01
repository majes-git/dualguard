package io.github.majesgit.dualguard;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.Log;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.security.GeneralSecurityException;
import java.util.Map;
import java.util.function.Consumer;

import io.github.majesgit.dualguard.core.mobile.KeyAnswer;
import io.github.majesgit.dualguard.core.mobile.Login;
import io.github.majesgit.dualguard.core.mobile.Mobile;
import io.github.majesgit.dualguard.core.mobile.Passkey;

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
    private KeyDialog securityKey; // the last one, or null
    private volatile boolean inFront;
    private final CancellationSignal leaving = new CancellationSignal();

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

    /** Asks for a finger or a code if the profile needs one. */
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
        byte[] key = Fingerprint.publicKey(info);
        if (key == null || TunnelService.busy(name) != null) {
            askForCode(name, null);
        } else {
            askForFinger(info, key);
        }
    }

    private void askForFinger(Profiles.Info info, byte[] key) {
        startLogin(info.name(), profile -> Mobile.startLogin(profile, key), login -> sign(info, login));
    }

    private interface Start {
        Login login(String profile) throws Exception;
    }

    /** The server sends what the key has to sign. */
    private void startLogin(String name, Start start, Consumer<Login> then) {
        TunnelService.prepares(name, true);
        new Thread(() -> {
            Login login = null;
            String error = null;
            try {
                login = start.login(profiles.read(name));
            } catch (Exception e) {
                Log.e("DualGuard", "connecting " + name, e);
                error = TunnelService.translate(e.getMessage());
            }
            TunnelService.prepares(name, false);
            if (error != null) {
                TunnelService.failed(name, error);
                return;
            }
            Login started = login;
            runOnUiThread(() -> {
                if (!isDestroyed()) {
                    then.accept(started);
                }
            });
        }).start();
    }

    private void sign(Profiles.Info info, Login login) {
        String name = info.name();
        if (!login.getRefused().isEmpty()) {
            Log.i("DualGuard", "fingerprint: " + login.getRefused());
            if (login.getUnknown()) {
                Fingerprint.remove(info);
            }
            askForCode(name, TunnelService.translate(login.getRefused()));
            return;
        }
        try {
            Fingerprint.sign(this, info, login.getMessage(), leaving, new Fingerprint.Answer() {
                @Override
                public void signed(byte[] signature) {
                    asked = name;
                    TunnelService.connect(TunnelActivity.this, name, (vpn, profile) -> vpn.connectSigned(profile, login, signature));
                }

                @Override
                public void useCode(String reason) {
                    if (!isDestroyed()) {
                        askForCode(name, reason);
                    }
                }
            });
        } catch (GeneralSecurityException e) {
            Log.i("DualGuard", "fingerprint: " + e);
            Fingerprint.remove(info);
            askForCode(name, getString(R.string.finger_changed));
        }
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
        askForCode(getString(R.string.code_title, name), R.string.code_text, R.string.login_again, error, code -> login(name, code),
                () -> usePasskey(name), () -> useKey(name));
    }

    /** Asks for a FIDO2 key like a YubiKey. */
    private void useKey(String name) {
        startLogin(name, Mobile::startKeyLogin, login -> {
            if (!login.getRefused().isEmpty()) {
                askForCode(name, TunnelService.translate(login.getRefused()));
                return;
            }
            askForKey(R.string.key_use, (key, pin) -> key.sign(login, pin), answer -> {
                asked = name;
                TunnelService.connect(this, name, (vpn, profile) -> vpn.connectKey(profile, login, answer));
            }, error -> askForCode(name, error));
        });
    }

    void askForKey(int title, KeyDialog.Use use, Consumer<KeyAnswer> then, Consumer<String> failed) {
        if (securityKey != null) {
            securityKey.stop();
        }
        securityKey = new KeyDialog(this, title, use, new KeyDialog.Result() {
            @Override
            public void answer(KeyAnswer answer) {
                then.accept(answer);
            }

            @Override
            public void failed(String error) {
                failed.accept(error);
            }
        });
        securityKey.askForPin(null);
    }

    /** The server confirms the login on a page in the browser. */
    private void usePasskey(String name) {
        TunnelService.prepares(name, true);
        new Thread(() -> {
            String error = null;
            boolean opened = false, canceled = false;
            try {
                Passkey passkey = Mobile.startPasskey(profiles.read(name));
                opened = true;
                TunnelService.waitsFor(this, passkey);
                Browser.open(this, passkey.getURL());
                if (passkey.await()) {
                    asked = name;
                    TunnelService.connect(this, name, (vpn, profile) -> vpn.connectPasskey(profile, passkey));
                } else {
                    canceled = true;
                    TunnelService.prepares(name, false);
                }
            } catch (Exception e) {
                Log.e("DualGuard", "connecting " + name, e);
                error = e instanceof ActivityNotFoundException ? getString(R.string.no_browser) : TunnelService.translate(e.getMessage());
                TunnelService.cancelBrowser(TunnelService.browser());
                TunnelService.prepares(name, false);
            }
            if (opened) {
                TunnelService.waitsFor(this, null);
            }
            String why = error;
            boolean away = opened, again = canceled || error != null;
            runOnUiThread(() -> {
                if (isDestroyed()) {
                    return;
                }
                if (away && !inFront) {
                    Browser.close(this);
                }
                if (again) {
                    askForCode(name, why);
                }
            });
        }).start();
    }

    /** passkey and key are null if there is no other way. */
    void askForCode(String title, int text, int button, String error, Consumer<String> then, Runnable passkey, Runnable key) {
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
        box.addView(Ui.text(this, getString(text), 16, R.color.text_dim));
        box.addView(code, Ui.wide(this, 8));
        if (error != null) {
            TextView problem = Ui.text(this, MainActivity.sentence(error), 14, R.color.bad);
            box.addView(problem, Ui.wide(this, 4));
        }
        if (key != null) {
            Button other = Ui.button(this, R.string.key_use, false, v -> {
                dialog.dismiss();
                key.run();
            });
            other.setBackground(null);
            other.setPadding(0, 0, 0, 0);
            box.addView(other, new LinearLayout.LayoutParams(-2, -2));
        }
        AlertDialog.Builder builder = new AlertDialog.Builder(this).setTitle(title).setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(button, (d, which) -> then.accept(code.getText().toString()));
        if (passkey != null) {
            builder.setNeutralButton(R.string.passkey_use, (d, which) -> passkey.run());
        }
        dialog = builder.create();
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
        inFront = true;
        Passkey passkey = TunnelService.browser();
        if (passkey != null) { // the answer may be on its way
            handler.postDelayed(() -> TunnelService.cancelBrowser(passkey), 1500);
        }
        TunnelService.watch(this::refreshNow);
        tick.run(); // before the page appears
    }

    @Override
    protected void onPause() {
        inFront = false;
        handler.removeCallbacks(tick);
        TunnelService.watch(null);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (dialog != null) {
            dialog.dismiss();
        }
        if (securityKey != null) {
            securityKey.stop();
        }
        leaving.cancel();
        super.onDestroy();
    }
}
