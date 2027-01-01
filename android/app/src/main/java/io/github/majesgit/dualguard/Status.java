package io.github.majesgit.dualguard;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.HashMap;
import java.util.Map;

/** The state of one tunnel. The fields are those of status in Go. */
record Status(String state, String reason, long handshake, long expires, long received, long sent,
              boolean tls, String servers, String addresses, String routes, String dns, String domains, boolean canAddKey, boolean canAddPasskey,
              boolean canAddSecurityKey) {
    static final String CONNECTING = "connecting", CONNECTED = "connected", INTERRUPTED = "interrupted", LOGIN = "login";

    static Map<String, Status> parse(String json) {
        Map<String, Status> all = new HashMap<>();
        try {
            JSONArray list = new JSONArray(json);
            for (int i = 0; i < list.length(); i++) {
                JSONObject o = list.getJSONObject(i);
                all.put(o.getString("name"), new Status(o.getString("state"), o.optString("reason"),
                        o.getLong("handshake"), o.getLong("expires"), o.getLong("received"), o.getLong("sent"),
                        o.getBoolean("tls"), lines(o, "servers"), lines(o, "addresses"), lines(o, "routes"),
                        lines(o, "dns"), lines(o, "domains"), o.getBoolean("can_add_key"), o.getBoolean("can_add_passkey"),
                        o.getBoolean("can_add_security_key")));
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        return all;
    }

    private static String lines(JSONObject o, String key) throws JSONException {
        return o.getJSONArray(key).join("\n").replace("\"", "").replace("\\/", "/");
    }

    /** What the app says about a profile. status is null without a tunnel. */
    static String text(Context c, String name, Status status) {
        Boolean busy = TunnelService.busy(name);
        if (busy != null) {
            return c.getString(busy ? R.string.state_connecting : R.string.state_disconnecting);
        }
        if (status == null) {
            return c.getString(R.string.state_off);
        }
        return c.getString(switch (status.state) {
            case CONNECTING -> R.string.state_connecting;
            case INTERRUPTED -> R.string.state_interrupted;
            case LOGIN -> R.string.state_login;
            default -> R.string.state_connected;
        });
    }

    static int color(Context c, String name, Status status) {
        int id;
        if (TunnelService.busy(name) != null) {
            id = R.color.busy;
        } else if (status == null) {
            id = R.color.off;
        } else {
            id = switch (status.state) {
                case CONNECTING -> R.color.busy;
                case INTERRUPTED, LOGIN -> R.color.bad;
                default -> R.color.good;
            };
        }
        return c.getColor(id);
    }
}
