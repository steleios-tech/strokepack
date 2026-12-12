package sfi;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HKDF (RFC 5869) with an empty salt, over HmacSHA256, HmacSHA384 or
 * HmacSHA512. JDK 24 has javax.crypto.KDF only as a preview API, so extract
 * and expand are written out with the HMAC.
 */
final class Hkdf {
    private Hkdf() {}

    static byte[] derive(String hmac, byte[] ikm, byte[] info, int length) {
        if (hmac == null || ikm == null || info == null) {
            throw new IllegalArgumentException("bad HKDF arguments");
        }
        int hashLen = switch (hmac) {
            case "HmacSHA256" -> 32;
            case "HmacSHA384" -> 48;
            case "HmacSHA512" -> 64;
            default -> throw new IllegalArgumentException("bad HKDF hash");
        };
        if (length < 1 || length > 255 * hashLen) {
            throw new IllegalArgumentException("bad HKDF arguments");
        }
        byte[] prk = null;
        try {
            Mac mac = Mac.getInstance(hmac);
            // Extract: an empty salt means HashLen zero bytes (RFC 5869 §2.2).
            mac.init(new SecretKeySpec(new byte[hashLen], hmac));
            prk = mac.doFinal(ikm);
            // Expand.
            mac.init(new SecretKeySpec(prk, hmac));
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
            throw new IllegalStateException(hmac + " unavailable", e);
        } finally {
            if (prk != null) {
                Arrays.fill(prk, (byte) 0);
            }
        }
    }
}
