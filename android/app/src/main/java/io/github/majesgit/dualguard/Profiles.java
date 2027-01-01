package io.github.majesgit.dualguard;

import android.content.Context;
import android.util.AtomicFile;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import io.github.majesgit.dualguard.core.mobile.Mobile;

/** Profiles in the private folder of the app. */
final class Profiles {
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
                if (file.endsWith(".dgconf")) {
                    all.add(file.substring(0, file.length() - ".dgconf".length()));
                }
            }
        }
        all.sort(String.CASE_INSENSITIVE_ORDER);
        return all;
    }

    String read(String name) throws IOException {
        return new String(file(name).readFully(), StandardCharsets.UTF_8);
    }

    /** Takes a file or a one-time code. Returns the name. Needs the network for a code. */
    String add(String text) throws Exception {
        String profile = Mobile.importProfile(text, "");
        String name = Mobile.name(profile);
        AtomicFile file = file(name);
        FileOutputStream out = file.startWrite();
        try {
            out.write(profile.getBytes(StandardCharsets.UTF_8));
            file.finishWrite(out);
        } catch (IOException e) {
            file.failWrite(out);
            throw e;
        }
        return name;
    }

    void remove(String name) {
        file(name).delete();
    }

    private AtomicFile file(String name) {
        return new AtomicFile(new File(folder, name + ".dgconf"));
    }
}
