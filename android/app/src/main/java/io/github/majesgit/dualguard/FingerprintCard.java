package io.github.majesgit.dualguard;

import android.hardware.biometrics.BiometricManager;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

/** The part of the page about a profile that lets a finger or a face replace the code. */
final class FingerprintCard {
    final LinearLayout card;
    private final DetailActivity page;
    private final Switch on;
    private final TextView hint;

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
    }

    /** status is null without a tunnel. */
    void refresh(Status status, boolean busy) {
        int state = Fingerprint.state(page);
        boolean known = Fingerprint.publicKey(page.info()) != null, adding = page.addsFingerprint();
        boolean connected = status != null && !status.state().equals(Status.LOGIN);
        boolean ready = state == BiometricManager.BIOMETRIC_SUCCESS && connected && status.canAddKey();
        card.setVisibility(state == BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE && !known ? View.GONE : View.VISIBLE);
        on.setChecked(known && !adding);
        on.setEnabled(!adding && !busy && (known || ready));
        MainActivity.set(hint, page.getString(known || adding || ready ? R.string.finger_hint
                : state != BiometricManager.BIOMETRIC_SUCCESS ? R.string.finger_none
                : !connected ? R.string.finger_connect : R.string.finger_forbidden));
    }
}
