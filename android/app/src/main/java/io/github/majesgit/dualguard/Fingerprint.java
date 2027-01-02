package io.github.majesgit.dualguard;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Log;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;

/**
 * Keys in the secure hardware of the phone, one for each profile. Each signature needs a finger or a
 * face. A new finger makes the keys useless.
 */
final class Fingerprint {
    private static final String STORE = "AndroidKeyStore", TAG = "DualGuard";

    private Fingerprint() {
    }

    /** One of the BIOMETRIC_ constants of BiometricManager. */
    static int state(Context c) {
        BiometricManager m = c.getSystemService(BiometricManager.class);
        if (m == null) {
            return BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE;
        }
        return Build.VERSION.SDK_INT >= 30 ? m.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) : m.canAuthenticate();
    }

    private static String alias(Profiles.Info profile) {
        return "login " + profile.key();
    }

    /** The public key for a profile, or null if there is none. */
    static byte[] publicKey(Profiles.Info profile) {
        try {
            KeyStore s = store();
            if (!s.containsAlias(alias(profile))) { // Android 10 reports it as an error below
                return null;
            }
            Certificate c = s.getCertificate(alias(profile));
            return c == null ? null : c.getPublicKey().getEncoded();
        } catch (GeneralSecurityException e) {
            Log.e(TAG, "fingerprint", e);
            return null;
        }
    }

    /** Makes a new key and returns the public one. */
    static byte[] create(Profiles.Info profile) throws GeneralSecurityException {
        try {
            return create(profile, true);
        } catch (StrongBoxUnavailableException e) { // most phones only have the other secure hardware
            return create(profile, false);
        }
    }

    private static byte[] create(Profiles.Info profile, boolean strongBox) throws GeneralSecurityException {
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias(profile), KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true).setIsStrongBoxBacked(strongBox);
        if (Build.VERSION.SDK_INT >= 30) { // the default of older versions
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE);
        g.initialize(b.build());
        return g.generateKeyPair().getPublic().getEncoded();
    }

    static void remove(Profiles.Info profile) {
        try {
            store().deleteEntry(alias(profile));
        } catch (GeneralSecurityException e) {
            Log.e(TAG, "fingerprint", e);
        }
    }

    /** Throws an InvalidKeyException if the fingerprints of the phone have changed. */
    private static Signature signature(Profiles.Info profile) throws GeneralSecurityException {
        if (!(store().getKey(alias(profile), null) instanceof PrivateKey key)) {
            throw new InvalidKeyException("no key");
        }
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        return s;
    }

    private static KeyStore store() throws GeneralSecurityException {
        KeyStore s = KeyStore.getInstance(STORE);
        try {
            s.load(null);
        } catch (IOException e) {
            throw new GeneralSecurityException(e);
        }
        return s;
    }

    /** What follows after the question for the finger. All run on the main thread. */
    interface Answer {
        void signed(byte[] signature);

        /** reason is null if the user prefers a code. */
        void useCode(String reason);
    }

    /** Asks for the finger and signs the message. Nothing follows if the user does not want to log in. */
    static void sign(Activity a, Profiles.Info profile, byte[] message, CancellationSignal cancel, Answer answer) throws GeneralSecurityException {
        Signature signature = signature(profile);
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(a).setTitle(a.getString(R.string.code_title, profile.name()))
                .setSubtitle(a.getString(R.string.finger_text)).setConfirmationRequired(false)
                .setNegativeButton(a.getString(R.string.finger_code), a.getMainExecutor(), (d, which) -> answer.useCode(null));
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        }
        b.build().authenticate(new BiometricPrompt.CryptoObject(signature), cancel, a.getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                try {
                    Signature s = result.getCryptoObject().getSignature();
                    s.update(message);
                    answer.signed(s.sign());
                } catch (GeneralSecurityException e) {
                    Log.e(TAG, "fingerprint", e);
                    answer.useCode(e.getMessage());
                }
            }

            @Override
            public void onAuthenticationError(int code, CharSequence text) {
                Log.i(TAG, "fingerprint: " + text);
                if (code != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && code != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                    answer.useCode(text.toString()); // like too many attempts
                }
            }
        });
    }
}
