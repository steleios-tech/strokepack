package sfi;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The sub-keys of one master key under one suite (spec §5), the keystream
 * and the HMAC-SHA256 tag. The master key itself is never kept.
 */
public final class SurfaceCipher {
    static final String KDF_LABEL = "lang-sphere/surface-cipher/v2";
    public static final int NONCE_BYTES = 12;
    public static final int TAG_BYTES = 32;
    private static final String HMAC = "HmacSHA256";

    private final CipherSuite suite;
    private final byte[] encKey;
    private final byte[] macKey;

    public SurfaceCipher(byte[] masterKey, CipherSuite suite) throws SfiException {
        if (masterKey == null || masterKey.length != KeyFile.KEY_BYTES) {
            throw SfiException.argument("key must be 32 bytes");
        }
        this.suite = Objects.requireNonNull(suite, "suite");
        this.encKey = Hkdf.derive(masterKey, label("enc/" + suite.suiteName()), 32);
        this.macKey = Hkdf.derive(masterKey, label("mac"), 32);
    }

    private static byte[] label(String s) {
        return (KDF_LABEL + "/" + s).getBytes(StandardCharsets.US_ASCII);
    }

    public CipherSuite suite() {
        return suite;
    }

    /** Copies of the sub-keys, for conformance tests only. */
    byte[] encKey() {
        return encKey.clone();
    }

    byte[] macKey() {
        return macKey.clone();
    }

    Keystream keystream(byte[] nonce) throws SfiException {
        if (nonce == null || nonce.length != NONCE_BYTES) {
            throw SfiException.argument("nonce must be 12 bytes");
        }
        try {
            return new Keystream(suite.open(encKey, nonce));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cipher suite " + suite.suiteName() + " unavailable", e);
        }
    }

    /** HMAC-SHA256(macKey, data[off, off + len)). */
    byte[] tag(byte[] data, int off, int len) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(macKey, HMAC));
            mac.update(data, off, len);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** Constant-time check of the tag stored at {@code file[len, len + 32)} over {@code file[0, len)}. */
    boolean verify(byte[] file, int len) {
        if (len < 0 || file.length - len != TAG_BYTES) {
            return false;
        }
        byte[] good = tag(file, 0, len);
        byte[] stored = Arrays.copyOfRange(file, len, len + TAG_BYTES);
        return MessageDigest.isEqual(good, stored);
    }
}
