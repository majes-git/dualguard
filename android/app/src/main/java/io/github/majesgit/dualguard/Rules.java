package io.github.majesgit.dualguard;

import android.content.Context;
import android.util.AtomicFile;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** In which networks the profiles connect by themselves. The fields are those of rule in Go. */
final class Rules {
    static final String NEVER = "never", ALWAYS = "always", EXCEPT = "except", ONLY = "only";

    record Rule(boolean mobile, String wlan, List<String> names) {
        static final Rule FIRST = new Rule(true, ALWAYS, List.of());

        /** Whether the name of the WLAN matters, which needs the location. */
        boolean needsName() {
            return EXCEPT.equals(wlan) || ONLY.equals(wlan);
        }
    }

    private static final Object lock = new Object();
    private final AtomicFile file;

    Rules(Context context) {
        file = new AtomicFile(new File(context.getFilesDir(), "ondemand.json"));
    }

    /** The JSON for OnDemand.setRules. */
    String text() {
        return read().toString();
    }

    boolean isEmpty() {
        return read().length() == 0;
    }

    /** Returns null if the profile does not connect by itself. */
    Rule get(String name) {
        JSONObject o = read().optJSONObject(name);
        if (o == null) {
            return null;
        }
        List<String> names = new ArrayList<>();
        JSONArray list = o.optJSONArray("names");
        for (int i = 0; list != null && i < list.length(); i++) {
            names.add(list.optString(i));
        }
        return new Rule(o.optBoolean("mobile"), o.optString("wlan", NEVER), names);
    }

    /** null removes the rule. */
    void set(String name, Rule rule) throws IOException {
        synchronized (lock) {
            JSONObject all = read();
            all.remove(name);
            if (rule != null) {
                try {
                    all.put(name, new JSONObject().put("mobile", rule.mobile).put("wlan", rule.wlan)
                            .put("names", new JSONArray(rule.names)));
                } catch (JSONException e) {
                    throw new IllegalStateException(e);
                }
            }
            write(all);
        }
    }

    void rename(String old, String name) throws IOException {
        synchronized (lock) {
            Rule rule = get(old);
            if (rule != null) {
                set(name, rule);
                set(old, null);
            }
        }
    }

    private JSONObject read() {
        synchronized (lock) {
            try {
                return new JSONObject(new String(file.readFully(), StandardCharsets.UTF_8));
            } catch (IOException e) { // there are no rules yet
                return new JSONObject();
            } catch (JSONException e) {
                Log.e("DualGuard", "rules", e);
                return new JSONObject();
            }
        }
    }

    private void write(JSONObject all) throws IOException {
        FileOutputStream out = file.startWrite();
        try {
            out.write(all.toString().getBytes(StandardCharsets.UTF_8));
            file.finishWrite(out);
        } catch (IOException e) {
            file.failWrite(out);
            throw e;
        }
    }
}
