package io.github.majesgit.dualguard;

import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.ImageDecoder;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.util.Base64;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** The list of all profiles, each with a switch. */
public class MainActivity extends TunnelActivity {
    private static final String TAG = "DualGuard";
    private static final int SCAN = 1, OPEN = 2;
    private static final int MAX_FILE = 64 * 1024;

    private final List<Card> cards = new ArrayList<>();
    private List<String> shown; // the names in the list
    private LinearLayout list;
    private View add, importing;
    private Rules rules;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        rules = new Rules(this);
        LinearLayout all = Ui.column(this);
        TextView title = Ui.title(this, getString(R.string.app_name), 28);
        title.setPadding(Ui.dp(this, 4), Ui.dp(this, 16), 0, Ui.dp(this, 8));
        all.addView(title);
        list = Ui.column(this);
        all.addView(list);
        LinearLayout bottom = Ui.column(this);
        importing = Ui.text(this, getString(R.string.importing), 14, R.color.text_dim);
        ((TextView) importing).setGravity(Gravity.CENTER);
        importing.setVisibility(View.GONE);
        bottom.addView(importing, Ui.wide(this, 0));
        add = Ui.button(this, R.string.add, true, v -> chooseImport());
        bottom.addView(add, Ui.wide(this, 8));
        Ui.show(this, all, bottom);
        if (state == null) {
            TunnelService.applyRules(this); // Android may have stopped the app
            onIntent(getIntent());
        }
    }

    /** The views of one profile. */
    private final class Card {
        final String name;
        final TextView state, error;
        final View dot, login;
        final Switch toggle;

        Card(String name) {
            this.name = name;
            MainActivity a = MainActivity.this;
            Profiles.Info info = profiles.info(name);
            LinearLayout card = Ui.card(a);
            LinearLayout top = Ui.row(a), texts = Ui.column(a), line = Ui.row(a);
            texts.addView(Ui.oneLine(Ui.title(a, name, 18)));
            dot = Ui.dot(a, 0);
            state = Ui.oneLine(Ui.text(a, "", 14, R.color.text_dim));
            line.addView(dot);
            line.addView(state);
            texts.addView(line, Ui.wide(a, 4));
            toggle = new Switch(a);
            toggle.setContentDescription(name);
            toggle.setMinHeight(Ui.dp(a, 48));
            toggle.setMinWidth(Ui.dp(a, 56));
            toggle.setOnClickListener(v -> {
                if (toggle.isChecked()) {
                    connect(name);
                } else {
                    disconnect(name);
                }
                refreshNow(); // the switch shows the state, not the wish
            });
            top.addView(texts, Ui.rest());
            top.addView(toggle);
            card.addView(top);
            error = Ui.text(a, "", 14, R.color.bad);
            card.addView(error, Ui.wide(a, 8));
            login = Ui.button(a, R.string.login_again, true, v -> connect(name));
            card.addView(login, Ui.wide(a, 12));
            mode = info == null ? "" : getString(info.modeText());
            Ui.clickable(card, v -> startActivity(new Intent(a, DetailActivity.class).putExtra(DetailActivity.NAME, name)));
            list.addView(card, Ui.wide(a, 12));
        }

        final String mode;

        void show(Status s) {
            Boolean busy = TunnelService.busy(name);
            Ui.setDot(dot, Status.color(MainActivity.this, name, s));
            set(state, Status.text(MainActivity.this, name, s) + (mode.isEmpty() ? "" : " · " + mode)
                    + (rules.get(name) == null ? "" : " · " + getString(R.string.on_demand)));
            toggle.setChecked(busy == null ? s != null : busy);
            toggle.setEnabled(busy == null || TunnelService.endable(name));
            boolean ended = busy == null && s != null && s.state().equals(Status.LOGIN);
            String problem = TunnelService.error(name);
            if (problem == null && ended) {
                problem = TunnelService.translate(s.reason()) + ". " + getString(R.string.login_hint);
            }
            set(error, problem == null ? "" : sentence(problem));
            error.setVisibility(problem == null ? View.GONE : View.VISIBLE);
            login.setVisibility(ended ? View.VISIBLE : View.GONE);
        }
    }

    /** Without this, a screen reader repeats the text every second. */
    static void set(TextView view, String text) {
        if (!text.contentEquals(view.getText())) {
            view.setText(text);
        }
    }

    static String sentence(String text) {
        return text.isEmpty() ? text : text.substring(0, 1).toUpperCase() + text.substring(1);
    }

    @Override
    void refresh(Map<String, Status> status) {
        List<String> names = profiles.names();
        if (!names.equals(shown)) {
            shown = names;
            list.removeAllViews();
            cards.clear();
            for (String name : names) {
                cards.add(new Card(name));
            }
            if (names.isEmpty()) {
                showEmpty();
            }
        }
        for (Card c : cards) {
            c.show(status.get(c.name));
        }
    }

    private void showEmpty() {
        LinearLayout box = Ui.column(this);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.setPadding(Ui.dp(this, 24), Ui.dp(this, 96), Ui.dp(this, 24), 0);
        ImageView icon = new ImageView(this);
        icon.setImageResource(R.drawable.icon);
        box.addView(icon, new LinearLayout.LayoutParams(Ui.dp(this, 72), Ui.dp(this, 72)));
        TextView title = Ui.title(this, getString(R.string.empty_title), 20);
        title.setGravity(Gravity.CENTER);
        box.addView(title, Ui.wide(this, 24));
        TextView text = Ui.text(this, getString(R.string.empty_text), 16, R.color.text_dim);
        text.setGravity(Gravity.CENTER);
        box.addView(text, Ui.wide(this, 8));
        list.addView(box);
    }

    private void chooseImport() {
        String[] ways = {getString(R.string.add_scan), getString(R.string.add_file), getString(R.string.add_text)};
        new AlertDialog.Builder(this).setTitle(R.string.add).setItems(ways, (d, which) -> {
            switch (which) {
                case 0 -> startActivityForResult(new Intent(this, ScanActivity.class), SCAN);
                case 1 -> startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), OPEN);
                default -> askForText();
            }
        }).show();
    }

    private void askForText() {
        EditText text = new EditText(this);
        text.setHint(R.string.text_hint);
        text.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        text.setMinLines(5);
        text.setMaxLines(10);
        text.setGravity(Gravity.TOP);
        FrameLayout box = new FrameLayout(this);
        box.setPadding(Ui.dp(this, 22), Ui.dp(this, 8), Ui.dp(this, 22), 0);
        box.addView(text);
        new AlertDialog.Builder(this).setTitle(R.string.add_text).setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.import_button, (d, which) -> importFrom(() -> new Source(text.getText().toString(), "")))
                .show();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || data == null) {
            return;
        }
        if (request == SCAN) {
            String text = data.getStringExtra(ScanActivity.TEXT);
            importFrom(() -> new Source(text, ""));
        } else if (request == OPEN && data.getData() != null) {
            importFrom(() -> open(data.getData()));
        }
    }

    private record Source(String text, String file) {
    }

    private interface Reader {
        Source read() throws Exception;
    }

    /** Needs the network for a one-time code, so it does not run on the main thread. */
    private void importFrom(Reader reader) {
        add.setEnabled(false);
        importing.setVisibility(View.VISIBLE);
        new Thread(() -> {
            String name = null, error = null;
            try {
                Source s = reader.read();
                name = new Profiles(getApplicationContext()).add(s.text, s.file);
                Log.i(TAG, "imported " + name);
            } catch (Exception e) {
                Log.e(TAG, "import", e);
                error = sentence(TunnelService.translate(e.getMessage()));
            }
            String added = name, problem = error;
            runOnUiThread(() -> {
                if (isDestroyed()) { // the page that replaces this one shows the list anyway
                    return;
                }
                add.setEnabled(true);
                importing.setVisibility(View.GONE);
                if (problem != null) {
                    message(R.string.import_failed, problem);
                } else {
                    Toast.makeText(this, getString(R.string.imported, added), Toast.LENGTH_SHORT).show();
                }
                refreshNow();
            });
        }).start();
    }

    /** A file with a profile or a picture of a QR code. */
    private Source open(Uri uri) throws Exception {
        String type = getContentResolver().getType(uri);
        if (type != null && type.startsWith("image/")) {
            Bitmap picture = ImageDecoder.decodeBitmap(ImageDecoder.createSource(getContentResolver(), uri), (decoder, info, source) -> {
                decoder.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE);
                int larger = Math.max(info.getSize().getWidth(), info.getSize().getHeight());
                decoder.setTargetSampleSize(Math.max(1, larger / 2000));
            });
            String text = QrCode.find(picture);
            if (text == null) {
                throw new IOException(getString(R.string.no_code_in_picture));
            }
            return new Source(text, "");
        }
        String name = "";
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && c.getString(0) != null) {
                name = c.getString(0);
            }
        }
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            byte[] data = new byte[MAX_FILE + 1];
            int size = 0;
            for (int n; size < data.length && (n = in.read(data, size, data.length - size)) > 0; ) {
                size += n;
            }
            if (size > MAX_FILE) {
                throw new IOException(getString(R.string.too_large));
            }
            return new Source(new String(data, 0, size, StandardCharsets.UTF_8), name);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        onIntent(intent);
    }

    private void onIntent(Intent intent) {
        String login = intent.getStringExtra(TunnelService.LOGIN); // a tap on the notification
        if (login != null && profiles.names().contains(login)) {
            connect(login);
        }
        onTestIntent(intent);
    }

    /** For test/android.sh. Other apps could send this too, so it works only in a debug build. */
    private void onTestIntent(Intent intent) {
        if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            return;
        }
        String text = intent.getStringExtra("import"), on = intent.getStringExtra("connect"), off = intent.getStringExtra("disconnect");
        if (text != null) {
            importFrom(() -> new Source(new String(Base64.decode(text, Base64.DEFAULT), StandardCharsets.UTF_8), ""));
        }
        if (on != null) {
            connect(on);
        }
        if (off != null) {
            disconnect(off);
        }
    }
}
