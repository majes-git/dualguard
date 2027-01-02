package io.github.majesgit.dualguard;

import android.hardware.biometrics.BiometricManager;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

/** The part of the page about a profile that sets up what replaces the code. */
final class FingerprintCard {
    final LinearLayout card;
    private final DetailActivity page;
    private final Switch on;
    private final TextView hint;
    private final Button passkey, key;

    FingerprintCard(DetailActivity page) {
        this.page = page;
        card = Ui.card(page);
        on = Ui.option(card, R.string.finger, 0, wish -> {
            if (wish) {
                page.addFingerprint();
            } else {
                Fingerprint.remove(page.info());
            }
            page.refreshNow(); // the switch shows the state, not the wish
        });
        hint = Ui.text(page, "", 14, R.color.text_dim);
        card.addView(hint);
        passkey = Ui.button(page, R.string.passkey_add, false, v -> page.addPasskey());
        card.addView(passkey, Ui.wide(page, 12));
        key = Ui.button(page, R.string.key_add, false, v -> page.addKey());
        card.addView(key, Ui.wide(page, 4));
    }

    /** status is null without a tunnel. */
    void refresh(Status status, boolean busy) {
        int state = Fingerprint.state(page);
        boolean known = Fingerprint.publicKey(page.info()) != null, adding = page.addsFingerprint();
        boolean connected = status != null && !status.state().equals(Status.LOGIN);
        boolean ready = state == BiometricManager.BIOMETRIC_SUCCESS && connected && status.canAddKey();
        boolean sensor = state != BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE || known, addable = connected && status.canAddPasskey();
        boolean takesKey = connected && status.canAddSecurityKey();
        card.setVisibility(sensor || addable || takesKey ? View.VISIBLE : View.GONE);
        on.setVisibility(sensor ? View.VISIBLE : View.GONE);
        hint.setVisibility(sensor ? View.VISIBLE : View.GONE);
        passkey.setVisibility(addable ? View.VISIBLE : View.GONE);
        key.setVisibility(takesKey ? View.VISIBLE : View.GONE);
        on.setChecked(known && !adding);
        on.setEnabled(!adding && !busy && (known || ready));
        MainActivity.set(hint, page.getString(known || adding || ready ? R.string.finger_hint
                : state != BiometricManager.BIOMETRIC_SUCCESS ? R.string.finger_none
                : !connected ? R.string.finger_connect : R.string.finger_forbidden));
    }
}
