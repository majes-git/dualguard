package io.github.majesgit.dualguard;

import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.os.Bundle;
import android.text.InputType;
import android.text.format.DateUtils;
import android.text.format.Formatter;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import io.github.majesgit.dualguard.core.mobile.KeyAnswer;
import io.github.majesgit.dualguard.core.mobile.KnownKeys;

/** Everything about one profile. */
public class DetailActivity extends TunnelActivity {
    static final String NAME = "name";

    private final Map<Integer, TextView> fields = new LinkedHashMap<>();
    private String name;
    private Profiles.Info info;
    private TextView state, error, onlyOff;
    private View dot;
    private OnDemandCard onDemand; // null if a login needs the user
    private FingerprintCard fingerprint; // null if not
    private boolean adding; // a fingerprint
    private Button toggle, login, rename, remove;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        name = saved != null ? saved.getString(NAME) : getIntent().getStringExtra(NAME);
        info = profiles.info(name);
        if (info == null) {
            finish();
            return;
        }
        LinearLayout all = Ui.column(this);
        Button back = Ui.button(this, R.string.back, false, v -> finish());
        back.setText("‹ " + getString(R.string.app_name));
        back.setContentDescription(getString(R.string.back));
        back.setBackground(null);
        back.setPadding(Ui.dp(this, 4), 0, Ui.dp(this, 16), 0);
        all.addView(back, new LinearLayout.LayoutParams(-2, -2));
        TextView title = Ui.title(this, name, 28);
        title.setPadding(Ui.dp(this, 4), 0, 0, 0);
        all.addView(title);

        LinearLayout card = Ui.card(this), line = Ui.row(this);
        dot = Ui.dot(this, 0);
        state = Ui.title(this, "", 16);
        line.addView(dot);
        line.addView(state);
        card.addView(line);
        error = Ui.text(this, "", 14, R.color.bad);
        card.addView(error, Ui.wide(this, 8));
        login = Ui.button(this, R.string.login_again, true, v -> connect(name));
        card.addView(login, Ui.wide(this, 16));
        toggle = Ui.button(this, R.string.connect, true, v -> {
            if (TunnelService.status().containsKey(name) || TunnelService.endable(name)) {
                disconnect(name);
            } else {
                connect(name);
            }
        });
        card.addView(toggle, Ui.wide(this, 16));
        all.addView(card, Ui.wide(this, 16));

        if (!info.needsCode()) {
            onDemand = new OnDemandCard(this, name);
            all.addView(onDemand.card, Ui.wide(this, 12));
        } else {
            fingerprint = new FingerprintCard(this);
            all.addView(fingerprint.card, Ui.wide(this, 12));
        }

        LinearLayout details = Ui.card(this);
        for (int label : new int[]{R.string.field_mode, R.string.field_server, R.string.field_path, R.string.field_expires,
                R.string.field_handshake, R.string.field_traffic, R.string.field_addresses, R.string.field_routes,
                R.string.field_dns, R.string.field_domains}) {
            LinearLayout field = Ui.column(this);
            field.addView(Ui.text(this, getString(label), 13, R.color.text_dim));
            TextView value = Ui.text(this, "", 16, R.color.text);
            value.setTextIsSelectable(true);
            field.addView(value, Ui.wide(this, 2));
            details.addView(field, Ui.wide(this, fields.isEmpty() ? 0 : 14));
            fields.put(label, value);
        }
        all.addView(details, Ui.wide(this, 12));

        LinearLayout buttons = Ui.row(this);
        rename = Ui.button(this, R.string.rename, false, v -> askForName());
        remove = Ui.button(this, R.string.remove, false, v -> askToRemove());
        remove.setTextColor(getColor(R.color.bad));
        buttons.addView(rename, Ui.rest());
        LinearLayout.LayoutParams second = Ui.rest();
        second.leftMargin = Ui.dp(this, 12);
        buttons.addView(remove, second);
        all.addView(buttons, Ui.wide(this, 16));
        onlyOff = Ui.text(this, getString(R.string.only_off), 14, R.color.text_dim);
        onlyOff.setPadding(Ui.dp(this, 4), 0, 0, 0);
        all.addView(onlyOff, Ui.wide(this, 8));
        Ui.show(this, all, null);
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(NAME, name);
    }

    @Override
    void refresh(Map<String, Status> all) {
        if (info == null) {
            return;
        }
        Status s = all.get(name);
        Boolean busy = TunnelService.busy(name);
        boolean ended = busy == null && s != null && s.state().equals(Status.LOGIN);
        Ui.setDot(dot, Status.color(this, name, s));
        MainActivity.set(state, Status.text(this, name, s));
        String problem = TunnelService.error(name);
        if (problem == null && ended) {
            problem = TunnelService.translate(s.reason()) + ". " + getString(R.string.login_hint);
        }
        MainActivity.set(error, problem == null ? "" : MainActivity.sentence(problem));
        error.setVisibility(problem == null ? View.GONE : View.VISIBLE);
        login.setVisibility(ended ? View.VISIBLE : View.GONE);
        boolean endable = TunnelService.endable(name);
        toggle.setText(s == null && !endable ? R.string.connect : R.string.disconnect);
        toggle.setEnabled(busy == null || endable);
        toggle.setAlpha(busy == null || endable ? 1 : 0.5f);
        if (onDemand != null) {
            onDemand.refresh();
        }
        if (fingerprint != null) {
            fingerprint.refresh(s, busy != null);
        }
        boolean off = s == null && busy == null;
        for (Button b : new Button[]{rename, remove}) {
            b.setEnabled(off);
            b.setAlpha(off ? 1 : 0.5f);
        }
        onlyOff.setVisibility(off ? View.GONE : View.VISIBLE);

        show(R.string.field_mode, getString(info.modeText()));
        show(R.string.field_server, s == null || s.servers().isEmpty() || s.servers().equals(info.server())
                ? info.server() : info.server() + "\n" + s.servers());
        show(R.string.field_path, s != null && s.tls() ? getString(R.string.path_tls) : "");
        show(R.string.field_expires, s == null || s.expires() == 0 ? "" : time(s.expires()));
        show(R.string.field_handshake, s == null || s.handshake() == 0 ? "" : time(s.handshake()));
        show(R.string.field_traffic, s == null ? "" : getString(R.string.traffic,
                Formatter.formatFileSize(this, s.received()), Formatter.formatFileSize(this, s.sent())));
        show(R.string.field_addresses, s == null ? "" : s.addresses());
        show(R.string.field_routes, s == null ? "" : s.routes());
        show(R.string.field_dns, s == null ? "" : s.dns());
        show(R.string.field_domains, s == null || s.dns().isEmpty() ? "" : s.domains().isEmpty() ? getString(R.string.all_names) : s.domains());
    }

    Profiles.Info info() {
        return info;
    }

    boolean addsFingerprint() {
        return adding;
    }

    void addFingerprint() {
        addFingerprint(null);
    }

    void addPasskey() {
        addPasskey(null);
    }

    private void addPasskey(String problem) {
        askForCode(getString(R.string.passkey_add), R.string.finger_new_code, R.string.proceed, problem, code -> new Thread(() -> {
            String error = null;
            try {
                Browser.open(this, TunnelService.passkeyPage(name, code));
            } catch (ActivityNotFoundException e) {
                error = getString(R.string.no_browser);
            } catch (Exception e) {
                Log.e("DualGuard", "passkey", e);
                error = TunnelService.translate(e.getMessage());
            }
            String why = error;
            if (why != null) {
                runOnUiThread(() -> {
                    if (!isDestroyed()) {
                        addPasskey(why);
                    }
                });
            }
        }).start(), null, null);
    }

    /** The key comes before the code, which would be too old afterwards. */
    void addKey() {
        new Thread(() -> {
            try {
                KnownKeys known = TunnelService.knownKeys(name);
                runOnUiThread(() -> {
                    if (!isDestroyed()) {
                        askForKey(R.string.key_add, (key, pin) -> key.create(known, pin), answer -> registerKey(answer, null), this::keyFailed);
                    }
                });
            } catch (Exception e) {
                Log.e("DualGuard", "security key", e);
                runOnUiThread(() -> keyFailed(TunnelService.translate(e.getMessage())));
            }
        }).start();
    }

    private void keyFailed(String error) {
        if (!isDestroyed()) {
            message(R.string.key_add, MainActivity.sentence(error));
        }
    }

    private void registerKey(KeyAnswer key, String problem) {
        askForCode(getString(R.string.key_add), R.string.finger_new_code, R.string.finger_add, problem, code -> new Thread(() -> {
            String error = null;
            try {
                TunnelService.addSecurityKey(name, code, key);
            } catch (Exception e) {
                Log.e("DualGuard", "security key", e);
                error = TunnelService.translate(e.getMessage());
            }
            String why = error;
            runOnUiThread(() -> {
                if (isDestroyed()) {
                    return;
                }
                if (why != null) {
                    registerKey(key, why);
                } else {
                    message(R.string.key_add, getString(R.string.key_added));
                }
            });
        }).start(), null, null);
    }

    private void addFingerprint(String problem) {
        askForCode(getString(R.string.finger), R.string.finger_new_code, R.string.finger_add, problem, code -> {
            adding = true;
            refreshNow();
            Profiles.Info profile = info;
            new Thread(() -> {
                String error = null;
                try {
                    TunnelService.addKey(profile.name(), code, Fingerprint.create(profile));
                } catch (Exception e) {
                    Log.e("DualGuard", "fingerprint", e);
                    Fingerprint.remove(profile);
                    error = TunnelService.translate(e.getMessage());
                }
                String why = error;
                runOnUiThread(() -> {
                    adding = false;
                    if (isDestroyed()) {
                        return;
                    }
                    if (why != null) {
                        addFingerprint(why);
                    }
                    refreshNow();
                });
            }).start();
        }, null, null);
    }

    private String time(long seconds) {
        int date = DateUtils.isToday(seconds * 1000) ? 0 : DateUtils.FORMAT_SHOW_DATE;
        return DateUtils.formatDateTime(this, seconds * 1000, DateUtils.FORMAT_SHOW_TIME | date);
    }

    private void show(int label, String value) {
        TextView view = fields.get(label);
        MainActivity.set(view, value);
        ((View) view.getParent()).setVisibility(value.isEmpty() ? View.GONE : View.VISIBLE);
    }

    /** It may have connected by itself while a question was open. */
    private boolean isOn() {
        boolean on = TunnelService.status().containsKey(name) || TunnelService.busy(name) != null;
        if (on) {
            message(R.string.only_off, "");
        }
        return on;
    }

    @Override
    void onDemandAllowed() {
        if (onDemand != null) {
            onDemand.turnOn();
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (onDemand != null) {
            onDemand.onPermission(request);
        }
    }

    private void askForName() {
        EditText text = new EditText(this);
        text.setText(name);
        text.setSingleLine();
        text.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        text.setSelectAllOnFocus(true);
        FrameLayout box = new FrameLayout(this);
        box.setPadding(Ui.dp(this, 22), Ui.dp(this, 8), Ui.dp(this, 22), 0);
        box.addView(text);
        new AlertDialog.Builder(this).setTitle(R.string.rename).setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.rename, (d, which) -> {
                    try {
                        if (isOn()) {
                            return;
                        }
                        String changed = profiles.rename(name, text.getText().toString());
                        if (!changed.equals(name)) {
                            TunnelService.renamed(name, changed);
                            new Rules(this).rename(name, changed);
                            name = changed;
                            TunnelService.applyRules(this);
                        }
                        recreate();
                    } catch (Exception e) {
                        message(R.string.rename, MainActivity.sentence(TunnelService.translate(e.getMessage())));
                    }
                }).show();
    }

    private void askToRemove() {
        new AlertDialog.Builder(this).setTitle(getString(R.string.remove_title, name)).setMessage(R.string.remove_text)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.remove, (d, which) -> {
                    if (isOn()) {
                        return;
                    }
                    try {
                        new Rules(this).set(name, null);
                    } catch (IOException e) {
                        message(R.string.remove, e.getMessage());
                        return;
                    }
                    TunnelService.applyRules(this);
                    TunnelService.forgetError(name);
                    Fingerprint.remove(info);
                    profiles.remove(name);
                    finish();
                }).show();
    }
}
