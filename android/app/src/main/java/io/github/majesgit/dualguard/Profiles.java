package io.github.majesgit.dualguard;

import android.content.Context;
import android.util.AtomicFile;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import io.github.majesgit.dualguard.core.mobile.Mobile;

/** Profiles in the private folder of the app. */
final class Profiles {
    static final String STRONG = "strong", BASIC = "basic";
    private static final String EXTENSION = ".dgconf", SETTINGS = ".settings";

    /** What the app shows of a profile. */
    record Info(String name, String mode, String server, String key) {
        boolean needsCode() {
            return STRONG.equals(mode);
        }

        int modeText() {
            return switch (mode) {
                case STRONG -> R.string.mode_strong;
                case BASIC -> R.string.mode_basic;
                default -> R.string.mode_wireguard;
            };
        }
    }

    private final File folder;

    Profiles(Context context) {
        folder = new File(context.getFilesDir(), "profiles");
        folder.mkdirs();
    }

    List<String> names() {
        List<String> all = new ArrayList<>();
        String[] files = folder.list();
        if (files != null) {
            for (String file : files) {
                if (file.endsWith(EXTENSION)) {
                    all.add(file.substring(0, file.length() - EXTENSION.length()));
                }
            }
        }
        all.sort(String.CASE_INSENSITIVE_ORDER);
        return all;
    }

    String read(String name) throws IOException {
        return new String(file(name).readFully(), StandardCharsets.UTF_8);
    }

    /** Returns null if there is no such profile. */
    Info info(String name) {
        try {
            JSONObject o = new JSONObject(Mobile.info(read(name)));
            return new Info(name, o.getString("mode"), o.getString("server"), o.getString("key"));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Takes the text of a file or a QR code and returns the name. Needs the network for a one-time
     * code. file is the name of the file, or empty.
     */
    String add(String text, String file) throws Exception {
        String profile = Mobile.importProfile(text, file, String.join("\n", names()));
        String name = new JSONObject(Mobile.info(profile)).getString("name");
        write(name, profile);
        return name;
    }

    String rename(String old, String name) throws Exception {
        String profile = Mobile.rename(read(old), name);
        String changed = new JSONObject(Mobile.info(profile)).getString("name");
        if (changed.equals(old)) {
            return old;
        }
        if (names().contains(changed)) {
            throw new IOException("a profile named \"" + changed + "\" already exists");
        }
        write(changed, profile);
        String settings = settings(old);
        if (!settings.isEmpty()) {
            writeSettings(changed, settings);
        }
        remove(old);
        return changed;
    }

    void write(String name, String profile) throws IOException {
        write(file(name), profile);
    }

    /** What the server of a Basic profile has sent the last time, or empty. */
    String settings(String name) {
        try {
            return new String(settingsFile(name).readFully(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }

    void writeSettings(String name, String settings) throws IOException {
        write(settingsFile(name), settings);
    }

    private static void write(AtomicFile file, String text) throws IOException {
        FileOutputStream out = file.startWrite();
        try {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            file.finishWrite(out);
        } catch (IOException e) {
            file.failWrite(out);
            throw e;
        }
    }

    void remove(String name) {
        file(name).delete();
        settingsFile(name).delete();
    }

    private AtomicFile settingsFile(String name) {
        return new AtomicFile(new File(folder, name + SETTINGS));
    }

    private AtomicFile file(String name) {
        return new AtomicFile(new File(folder, name + EXTENSION));
    }
}
