package io.github.majesgit.dualguard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import io.github.majesgit.dualguard.core.mobile.Mobile;
import io.github.majesgit.dualguard.core.mobile.NFC;
import io.github.majesgit.dualguard.core.mobile.SecurityKey;

/**
 * Holds a security key in software to the phone, for test/android.sh: test/androidkey, which listens
 * on the port in the intent. Only in the debug version of the app.
 */
public class TestKey extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        KeyDialog.tap(new Card(Integer.parseInt(intent.getStringExtra("port"))));
    }

    private static final class Card implements KeyDialog.Connection, NFC {
        private final int port;
        private Socket socket;
        private BufferedReader answers;

        Card(int port) {
            this.port = port;
        }

        @Override
        public SecurityKey open() throws Exception {
            socket = new Socket("127.0.0.1", port);
            answers = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            return Mobile.openNFC(this);
        }

        @Override
        public byte[] transceive(byte[] command) throws Exception {
            StringBuilder line = new StringBuilder();
            for (byte b : command) {
                line.append(String.format("%02x", b & 0xff));
            }
            socket.getOutputStream().write(line.append('\n').toString().getBytes(StandardCharsets.US_ASCII));
            String answer = answers.readLine();
            if (answer == null) {
                throw new IOException("the card is gone");
            }
            byte[] bytes = new byte[answer.length() / 2];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) Integer.parseInt(answer.substring(2 * i, 2 * i + 2), 16);
            }
            return bytes;
        }

        @Override
        public void close() {
            try {
                if (socket != null) {
                    socket.close();
                }
            } catch (IOException e) {
                Log.i("DualGuard", "test key: " + e);
            }
        }
    }
}
