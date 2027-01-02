package io.github.majesgit.dualguard;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ActivityInfo;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.os.Build;
import android.os.SystemClock;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.Log;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.IOException;

import io.github.majesgit.dualguard.core.mobile.KeyAnswer;
import io.github.majesgit.dualguard.core.mobile.Mobile;
import io.github.majesgit.dualguard.core.mobile.NFC;
import io.github.majesgit.dualguard.core.mobile.SecurityKey;
import io.github.majesgit.dualguard.core.mobile.USB;

/**
 * Asks for the PIN of a security key and then waits until the user holds it to the phone or plugs it
 * in. The PIN comes first, because a key that is plugged in counts as a keyboard, which can hide the
 * one on the screen. All methods run on the main thread, unless they say something else.
 */
final class KeyDialog {
    private static final String TAG = "DualGuard", ALLOWED = "io.github.majesgit.dualguard.USB_ALLOWED";
    private static final byte[] USAGE_PAGE = {0x06, (byte) 0xd0, (byte) 0xf1}; // in the description of every FIDO key

    private static KeyDialog waiting; // the one that wants a key now, or null

    /** What to do with the key. Runs in a thread. */
    interface Use {
        KeyAnswer with(SecurityKey key, String pin) throws Exception;
    }

    /** Nothing follows if the user cancels. */
    interface Result {
        void answer(KeyAnswer answer);

        void failed(String error);
    }

    /** A connection with a key. */
    interface Connection {
        /** Runs in a thread. */
        SecurityKey open() throws Exception;

        /** Runs in the same thread. */
        void close();
    }

    private final Activity activity;
    private final int title;
    private final Use use;
    private final Result result;
    private final NfcAdapter nfc; // null without NFC
    private final UsbManager usb;
    private AlertDialog dialog;
    private TextView text;
    private String pin = "";
    private boolean working;
    private SecurityKey key; // at work, or null
    private volatile boolean lost; // the key was too far away for the last connection

    KeyDialog(Activity activity, int title, Use use, Result result) {
        this.activity = activity;
        this.title = title;
        this.use = use;
        this.result = result;
        nfc = NfcAdapter.getDefaultAdapter(activity);
        usb = activity.getSystemService(UsbManager.class);
    }

    /** error is why the last PIN did not work, or null. */
    void askForPin(String error) {
        EditText field = new EditText(activity);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setContentDescription(activity.getString(R.string.key_pin));
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setHint(R.string.key_pin);
        LinearLayout box = box();
        box.addView(Ui.text(activity, activity.getString(R.string.key_pin_text), 16, R.color.text_dim));
        box.addView(field, Ui.wide(activity, 8));
        if (error != null) {
            box.addView(Ui.text(activity, MainActivity.sentence(error), 14, R.color.bad), Ui.wide(activity, 4));
        }
        dialog = new AlertDialog.Builder(activity).setTitle(title).setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.proceed, (d, which) -> {
                    pin = field.getText().toString();
                    waitForKey();
                }).create();
        dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE);
        dialog.show();
        field.requestFocus();
        Button ok = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        field.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                ok.setEnabled(s.length() == 0 || s.length() >= 4);
            }
        });
    }

    private LinearLayout box() {
        LinearLayout box = Ui.column(activity);
        box.setPadding(Ui.dp(activity, 22), Ui.dp(activity, 8), Ui.dp(activity, 22), 0);
        return box;
    }

    private void waitForKey() {
        LinearLayout box = box();
        text = Ui.text(activity, activity.getString(nfc == null ? R.string.key_plug : nfc.isEnabled() ? R.string.key_hold : R.string.key_nfc_off), 18, R.color.text);
        text.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        box.addView(text);
        dialog = new AlertDialog.Builder(activity).setTitle(title).setView(box)
                .setNegativeButton(android.R.string.cancel, (d, which) -> stop())
                .setOnCancelListener(d -> stop()).create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.show();
        waiting = this;
        // The phone moves when the key touches it, and a new page would forget everything.
        activity.setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_LOCKED);
        if (nfc != null) {
            // Without this, Android opens the web page that a YubiKey has for phones.
            nfc.enableReaderMode(activity, this::found, NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B
                    | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
        }
        listen();
        Log.i(TAG, "waiting for a security key");
        lookAtUsb();
    }

    /** Ends everything, also when the page goes away. */
    void stop() {
        if (dialog != null) {
            dialog.dismiss();
        }
        if (waiting != this) {
            return;
        }
        waiting = null;
        activity.unregisterReceiver(receiver);
        activity.setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
        if (key != null) {
            key.cancel();
        }
        if (!working) {
            stopNfc();
        }
    }

    private void stopNfc() {
        if (nfc != null && waiting == null && !activity.isDestroyed()) {
            nfc.disableReaderMode(activity);
        }
    }

    private void show(int message) {
        show(activity.getString(message));
    }

    private void show(String message) {
        activity.runOnUiThread(() -> text.setText(message));
    }

    /** Uses a key that is there, if this waits for one. */
    private void connect(Connection connection) {
        if (waiting != this || working) {
            return;
        }
        working = true;
        lost = false;
        show(R.string.key_working);
        new Thread(() -> {
            KeyAnswer answer = null;
            String error = null;
            boolean opened = false;
            try {
                SecurityKey k = connection.open();
                opened = true;
                activity.runOnUiThread(() -> {
                    key = k;
                    if (waiting != this) {
                        k.cancel();
                    }
                });
                answer = use.with(k, pin);
            } catch (Exception e) {
                Log.i(TAG, "security key: " + e.getMessage());
                error = TunnelService.translate(e.getMessage());
            }
            KeyAnswer made = answer;
            String why = error;
            boolean again = lost || !opened;
            activity.runOnUiThread(() -> {
                key = null;
                if (waiting != this) { // canceled
                    return;
                }
                if (made == null && again) {
                    show(lost ? activity.getString(R.string.key_lost) : MainActivity.sentence(why));
                    return;
                }
                stop();
                if (made == null) {
                    result.failed(why);
                } else if (!made.getWrongPIN().isEmpty()) {
                    askForPin(TunnelService.translate(made.getWrongPIN()));
                } else {
                    result.answer(made);
                }
            });
            connection.close();
            activity.runOnUiThread(() -> {
                working = false;
                stopNfc();
            });
        }).start();
    }

    /** For the test in the emulator, which has no NFC. */
    static void tap(Connection connection) {
        if (waiting != null) {
            waiting.connect(connection);
        }
    }

    // NFC

    /** Runs in a thread. */
    private void found(Tag tag) {
        IsoDep card = IsoDep.get(tag);
        activity.runOnUiThread(() -> {
            if (card == null) { // like a ticket
                if (waiting == this && !working) {
                    show(MainActivity.sentence(TunnelService.translate("this is no security key")));
                }
                return;
            }
            connect(new Near(card));
        });
    }

    private final class Near implements Connection, NFC {
        private final IsoDep card;

        Near(IsoDep card) {
            this.card = card;
        }

        @Override
        public SecurityKey open() throws Exception {
            try {
                card.connect();
                card.setTimeout(5000); // making a key takes a moment
            } catch (IOException e) {
                lost = true;
                throw e;
            }
            return Mobile.openNFC(this);
        }

        @Override
        public byte[] transceive(byte[] command) throws Exception {
            try {
                return card.transceive(command);
            } catch (IOException e) {
                lost = true;
                throw e;
            }
        }

        /** Waits until the key is gone. Otherwise, Android would find it again and open its web page. */
        @Override
        public void close() {
            for (int i = 0; i < 40 && card.isConnected(); i++) {
                SystemClock.sleep(250);
            }
            try {
                card.close();
            } catch (IOException e) {
                Log.i(TAG, "security key: " + e);
            }
        }
    }

    // USB

    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (ALLOWED.equals(intent.getAction()) && !intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)) {
                show(R.string.key_denied);
                return;
            }
            lookAtUsb();
        }
    };

    @SuppressLint("UnspecifiedRegisterReceiverFlag") // older versions have no such flag
    private void listen() {
        IntentFilter filter = new IntentFilter(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        filter.addAction(ALLOWED);
        if (Build.VERSION.SDK_INT >= 33) {
            activity.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            activity.registerReceiver(receiver, filter);
        }
    }

    /** Uses the first key that is plugged in, or asks the user to allow that. */
    private void lookAtUsb() {
        if (usb == null) {
            return;
        }
        for (UsbDevice device : usb.getDeviceList().values()) {
            if (!hasReports(device)) {
                continue;
            }
            if (usb.hasPermission(device)) {
                connect(new Plugged(device));
            } else {
                // Android adds the answer, so it has to be mutable.
                usb.requestPermission(device, PendingIntent.getBroadcast(activity, 0,
                        new Intent(ALLOWED).setPackage(activity.getPackageName()), Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0));
            }
            return;
        }
    }

    private static boolean hasReports(UsbDevice device) {
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            if (hasReports(device.getInterface(i))) {
                return true;
            }
        }
        return false;
    }

    /** Keyboards and mice have another subclass or cannot receive reports. */
    private static boolean hasReports(UsbInterface i) {
        return i.getInterfaceClass() == UsbConstants.USB_CLASS_HID && i.getInterfaceSubclass() == 0
                && endpoint(i, UsbConstants.USB_DIR_IN) != null && endpoint(i, UsbConstants.USB_DIR_OUT) != null;
    }

    private static UsbEndpoint endpoint(UsbInterface i, int direction) {
        for (int n = 0; n < i.getEndpointCount(); n++) {
            UsbEndpoint e = i.getEndpoint(n);
            if (e.getType() == UsbConstants.USB_ENDPOINT_XFER_INT && e.getDirection() == direction) {
                return e;
            }
        }
        return null;
    }

    private final class Plugged implements Connection, USB {
        private final UsbDevice device;
        private UsbDeviceConnection connection;
        private UsbInterface claimed;
        private UsbEndpoint in, out;

        Plugged(UsbDevice device) {
            this.device = device;
        }

        @Override
        public SecurityKey open() throws Exception {
            connection = usb.openDevice(device);
            if (connection == null) {
                throw new IOException("there is no security key");
            }
            for (int n = 0; n < device.getInterfaceCount(); n++) {
                UsbInterface i = device.getInterface(n);
                if (!hasReports(i) || !connection.claimInterface(i, true)) {
                    continue;
                }
                if (isKey(i)) {
                    claimed = i;
                    in = endpoint(i, UsbConstants.USB_DIR_IN);
                    out = endpoint(i, UsbConstants.USB_DIR_OUT);
                    return Mobile.openUSB(this);
                }
                connection.releaseInterface(i);
            }
            throw new IOException("this is no security key");
        }

        /** Reads the description of the reports. */
        private boolean isKey(UsbInterface i) {
            byte[] d = new byte[256];
            int n = connection.controlTransfer(0x81, 0x06, 0x2200, i.getId(), d, d.length, 1000);
            for (int at = 0; at + USAGE_PAGE.length <= n; at++) {
                if (d[at] == USAGE_PAGE[0] && d[at + 1] == USAGE_PAGE[1] && d[at + 2] == USAGE_PAGE[2]) {
                    return true;
                }
            }
            return false;
        }

        @Override
        public void write(byte[] report) throws Exception {
            if (connection.bulkTransfer(out, report, report.length, 3000) != report.length) {
                throw new IOException("the security key does not answer");
            }
        }

        @Override
        public byte[] read(long timeout) {
            byte[] report = new byte[in.getMaxPacketSize()];
            long start = SystemClock.elapsedRealtime();
            int n = connection.bulkTransfer(in, report, report.length, (int) timeout);
            if (n == report.length) {
                return report;
            }
            // Android does not tell a timeout from a key that is gone. Do not ask all the time then.
            SystemClock.sleep(Math.min(20, Math.max(0, timeout - (SystemClock.elapsedRealtime() - start))));
            return new byte[0];
        }

        @Override
        public void touch() {
            show(R.string.key_touch);
        }

        @Override
        public void close() {
            if (connection == null) {
                return;
            }
            if (claimed != null) {
                connection.releaseInterface(claimed);
            }
            connection.close();
        }
    }
}
