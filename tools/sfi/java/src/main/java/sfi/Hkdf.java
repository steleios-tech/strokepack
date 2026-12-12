package sfi;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HKDF-SHA256 (RFC 5869) with an empty salt. JDK 24 has javax.crypto.KDF only
 * as a preview API, so extract and expand are written out with HmacSHA256.
 */
final class Hkdf {
    private static final String HMAC = "HmacSHA256";
    private static final int HASH_LEN = 32;

    private Hkdf() {}

    static byte[] derive(byte[] ikm, byte[] info, int length) {
        if (ikm == null || info == null || length < 1 || length > 255 * HASH_LEN) {
            throw new IllegalArgumentException("bad HKDF arguments");
        }
        byte[] prk = null;
        try {
            Mac mac = Mac.getInstance(HMAC);
            // Extract: an empty salt means HashLen zero bytes (RFC 5869 §2.2).
            mac.init(new SecretKeySpec(new byte[HASH_LEN], HMAC));
            prk = mac.doFinal(ikm);
            // Expand.
            mac.init(new SecretKeySpec(prk, HMAC));
            byte[] out = new byte[length];
            byte[] t = new byte[0];
            int at = 0;
            for (int i = 1; at < length; i++) {
                mac.update(t);
                mac.update(info);
                mac.update((byte) i);
                Arrays.fill(t, (byte) 0);
                t = mac.doFinal();
                int n = Math.min(t.length, length - at);
                System.arraycopy(t, 0, out, at, n);
                at += n;
            }
            Arrays.fill(t, (byte) 0);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        } finally {
            if (prk != null) {
                Arrays.fill(prk, (byte) 0);
            }
        }
    }
}
