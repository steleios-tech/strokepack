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
 * and the HMAC tag of the suite's hash. The master key itself is never kept.
 */
public final class SurfaceCipher {
    static final String KDF_LABEL = "lang-sphere/surface-cipher/v2";
    public static final int NONCE_BYTES = 12;
    /** The longest tag of any suite (HMAC-SHA512). */
    public static final int MAX_TAG_BYTES = 64;

    private final CipherSuite suite;
    private final byte[] encKey;
    private final byte[] macKey;

    public SurfaceCipher(byte[] masterKey, CipherSuite suite) throws SfiException {
        if (masterKey == null || masterKey.length != KeyFile.KEY_BYTES) {
            throw SfiException.argument("key must be 32 bytes");
        }
        this.suite = Objects.requireNonNull(suite, "suite");
        this.encKey = Hkdf.derive(suite.hmac(), masterKey, label("enc/" + suite.suiteName()), 32);
        this.macKey = Hkdf.derive(suite.hmac(), masterKey, label(suite.macLabel()), suite.tagBytes());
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

    /** HMAC(macKey, data[off, off + len)) with the suite's hash: {@code suite.tagBytes()} long. */
    byte[] tag(byte[] data, int off, int len) {
        String hmac = suite.hmac();
        try {
            Mac mac = Mac.getInstance(hmac);
            mac.init(new SecretKeySpec(macKey, hmac));
            mac.update(data, off, len);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(hmac + " unavailable", e);
        }
    }

    /**
     * Constant-time check of the tag stored at {@code file[len, len + tagBytes)}
     * over {@code file[0, len)}; the tag must be the suite's full length.
     */
    boolean verify(byte[] file, int len) {
        int tagBytes = suite.tagBytes();
        if (len < 0 || file.length - len != tagBytes) {
            return false;
        }
        byte[] good = tag(file, 0, len);
        byte[] stored = Arrays.copyOfRange(file, len, len + tagBytes);
        return MessageDigest.isEqual(good, stored);
    }
}
