package io.github.majesgit.dualguard;

import android.Manifest;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** The part of the page about a profile that says in which networks it connects by itself. */
final class OnDemandCard {
    private static final int NEAR = 200, ALWAYS = 201, NOTIFY = 202;
    private static final String[] WLANS = {Rules.NEVER, Rules.ALWAYS, Rules.EXCEPT, Rules.ONLY};

    final LinearLayout card;
    private final DetailActivity page;
    private final String name;
    private final Rules rules;
    private final Switch on, mobile;
    private final LinearLayout choices, names;
    private final TextView wlan, problem;
    private final Button solve, add;
    private List<String> shown = List.of();

    OnDemandCard(DetailActivity page, String name) {
        this.page = page;
        this.name = name;
        rules = new Rules(page);
        card = Ui.card(page);
        on = Ui.option(card, R.string.on_demand, 0, wish -> {
            if (wish) {
                page.allowOnDemand();
            } else {
                set(null);
            }
            refresh(); // the switch shows the state, not the wish
        });
        card.addView(Ui.text(page, page.getString(R.string.on_demand_text), 14, R.color.text_dim));
        choices = Ui.column(page);
        mobile = Ui.option(choices, R.string.on_mobile, 8, wish -> {
            Rules.Rule r = rules.get(name);
            if (r != null) {
                set(new Rules.Rule(wish, r.wlan(), r.names()));
            }
        });
        LinearLayout line = Ui.column(page);
        line.setMinimumHeight(Ui.dp(page, 48));
        line.addView(Ui.text(page, page.getString(R.string.in_wlan), 16, R.color.text));
        wlan = Ui.text(page, "", 14, R.color.accent);
        line.addView(wlan, Ui.wide(page, 2));
        line.setOnClickListener(v -> choose());
        choices.addView(line, Ui.wide(page, 8));
        names = Ui.column(page);
        choices.addView(names);
        add = Ui.button(page, R.string.wlan_add, false, v -> askForName());
        choices.addView(add, Ui.wide(page, 4));
        problem = Ui.text(page, "", 14, R.color.bad);
        choices.addView(problem, Ui.wide(page, 8));
        solve = Ui.button(page, R.string.location_allow, false, v -> solve());
        choices.addView(solve);
        card.addView(choices);
    }

    void refresh() {
        Rules.Rule r = rules.get(name);
        on.setChecked(r != null);
        choices.setVisibility(r == null ? View.GONE : View.VISIBLE);
        if (r == null) {
            return;
        }
        mobile.setChecked(r.mobile());
        MainActivity.set(wlan, page.getString(text(r.wlan())));
        boolean listed = r.needsName();
        names.setVisibility(listed ? View.VISIBLE : View.GONE);
        add.setVisibility(listed ? View.VISIBLE : View.GONE);
        if (!shown.equals(r.names())) {
            shown = r.names();
            names.removeAllViews();
            for (String n : shown) {
                addName(n);
            }
        }
        boolean allowed = Networks.namesAllowed(page), missing = listed && !(allowed && Networks.locationOn(page));
        MainActivity.set(problem, page.getString(allowed ? R.string.location_off : R.string.location_missing));
        problem.setVisibility(missing ? View.VISIBLE : View.GONE);
        solve.setText(allowed ? R.string.location_on : R.string.location_allow);
        solve.setVisibility(missing ? View.VISIBLE : View.GONE);
    }

    private static int text(String wlan) {
        return switch (wlan) {
            case Rules.ALWAYS -> R.string.wlan_always;
            case Rules.EXCEPT -> R.string.wlan_except;
            case Rules.ONLY -> R.string.wlan_only;
            default -> R.string.wlan_never;
        };
    }

    private void addName(String n) {
        LinearLayout line = Ui.row(page);
        line.addView(Ui.oneLine(Ui.text(page, n, 16, R.color.text)), Ui.rest());
        Button remove = Ui.button(page, R.string.remove, false, v -> {
            Rules.Rule r = rules.get(name);
            if (r != null) {
                List<String> rest = new ArrayList<>(r.names());
                rest.remove(n);
                set(new Rules.Rule(r.mobile(), r.wlan(), rest));
            }
        });
        remove.setContentDescription(page.getString(R.string.wlan_remove, n));
        line.addView(remove);
        names.addView(line);
    }

    private void set(Rules.Rule rule) {
        try {
            rules.set(name, rule);
        } catch (IOException e) {
            page.message(R.string.on_demand, e.getMessage());
            return;
        }
        TunnelService.applyRules(page);
        refresh();
    }

    /** After the user has allowed the VPN. */
    void turnOn() {
        set(Rules.Rule.FIRST);
        if (Build.VERSION.SDK_INT >= 33 && !Networks.granted(page, Manifest.permission.POST_NOTIFICATIONS)) {
            page.requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFY);
        }
    }

    private void choose() {
        Rules.Rule r = rules.get(name);
        if (r == null) {
            return;
        }
        String[] texts = new String[WLANS.length];
        int current = 0;
        for (int i = 0; i < WLANS.length; i++) {
            texts[i] = page.getString(text(WLANS[i]));
            if (WLANS[i].equals(r.wlan())) {
                current = i;
            }
        }
        new AlertDialog.Builder(page).setTitle(R.string.in_wlan).setSingleChoiceItems(texts, current, (d, which) -> {
            d.dismiss();
            Rules.Rule changed = new Rules.Rule(r.mobile(), WLANS[which], r.names());
            set(changed);
            if (changed.needsName() && !Networks.namesAllowed(page)) {
                explainLocation();
            }
        }).show();
    }

    private void askForName() {
        EditText text = new EditText(page);
        text.setHint(R.string.wlan_name);
        text.setSingleLine();
        text.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        if (!shown.contains(TunnelService.wlan())) {
            text.setText(TunnelService.wlan());
        }
        FrameLayout box = new FrameLayout(page);
        box.setPadding(Ui.dp(page, 22), Ui.dp(page, 8), Ui.dp(page, 22), 0);
        box.addView(text);
        new AlertDialog.Builder(page).setTitle(R.string.wlan_add).setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.wlan_add_button, (d, which) -> {
                    String n = text.getText().toString();
                    Rules.Rule r = rules.get(name);
                    if (r == null || n.isBlank() || r.names().contains(n)) {
                        return;
                    }
                    List<String> all = new ArrayList<>(r.names());
                    all.add(n);
                    set(new Rules.Rule(r.mobile(), r.wlan(), all));
                }).show();
    }

    private void solve() {
        if (Networks.namesAllowed(page)) {
            page.startActivity(new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS));
        } else {
            explainLocation();
        }
    }

    private void explainLocation() {
        new AlertDialog.Builder(page).setTitle(R.string.location_title).setMessage(R.string.location_text)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.proceed, (d, which) -> {
                    if (Networks.granted(page, Manifest.permission.ACCESS_FINE_LOCATION)) {
                        askAlways();
                    } else {
                        page.requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION,
                                Manifest.permission.ACCESS_COARSE_LOCATION}, NEAR);
                    }
                }).show();
    }

    /** Newer versions of Android do not allow to ask for both at once. */
    private void askAlways() {
        page.requestPermissions(new String[]{Manifest.permission.ACCESS_BACKGROUND_LOCATION}, ALWAYS);
    }

    void onPermission(int request) {
        boolean near = Networks.granted(page, Manifest.permission.ACCESS_FINE_LOCATION);
        if (request == NEAR && near) {
            askAlways();
        } else if (request == NEAR && !page.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION)
                || request == ALWAYS && !Networks.namesAllowed(page)
                && !page.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_BACKGROUND_LOCATION)) {
            // Android does not ask again, so only its settings help.
            page.startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", page.getPackageName(), null)));
        }
        if (request == NEAR || request == ALWAYS) {
            TunnelService.applyRules(page); // for the name of the current WLAN
            refresh();
        }
    }
}
