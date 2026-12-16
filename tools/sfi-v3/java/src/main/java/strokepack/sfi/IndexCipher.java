package strokepack.sfi;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The two sub-keys of one master key and one suite. */
final class IndexCipher {
    static final int NONCE_BYTES = 12;
    private static final int AES_BLOCK = 16;
    private static final String KDF_LABEL = "strokepack/index/v3/";

    private final Suite suite;
    private final byte[] encKey;
    private final byte[] macKey;

    IndexCipher(byte[] key, Suite suite) throws SfiException {
        if (key.length != KeyFile.KEY_BYTES) {
            throw SfiException.invalidArgument("key must be 32 bytes");
        }
        this.suite = suite;
        this.encKey = derive(key, suite, "enc", KeyFile.KEY_BYTES);
        this.macKey = derive(key, suite, "mac", suite.tagBytes());
    }

    /**
     * HKDF (RFC 5869), written out because Java 17 has none. No key here is
     * longer than one hash, so the expand step is a single block.
     */
    private static byte[] derive(byte[] key, Suite suite, String purpose, int length) {
        // An empty salt means as many zero bytes as the hash is long.
        byte[] secret = hmac(suite, new byte[suite.tagBytes()], key, 0, key.length);
        byte[] info = (KDF_LABEL + purpose + "/" + suite.label() + "\1").getBytes(StandardCharsets.US_ASCII);
        byte[] block = hmac(suite, secret, info, 0, info.length);
        byte[] out = Arrays.copyOf(block, length);
        Arrays.fill(secret, (byte) 0);
        Arrays.fill(block, (byte) 0);
        return out;
    }

    private static byte[] hmac(Suite suite, byte[] key, byte[] data, int from, int length) {
        try {
            Mac mac = Mac.getInstance(suite.hmac());
            mac.init(new SecretKeySpec(key, suite.hmac()));
            mac.update(data, from, length);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(suite.hmac() + " is not available", e);
        }
    }

    /** Checks in constant time that the tag ending the file covers the rest. */
    boolean verify(byte[] file) {
        int end = file.length - suite.tagBytes();
        return MessageDigest.isEqual(tag(file, end), Arrays.copyOfRange(file, end, file.length));
    }

    /** The tag over the first {@code end} bytes. */
    byte[] tag(byte[] file, int end) {
        return hmac(suite, macKey, file, 0, end);
    }

    /** AES-256-CTR. Encrypting zeros gives the keystream. */
    Cipher keystream(byte[] nonce) {
        byte[] counter = Arrays.copyOf(nonce, AES_BLOCK); // the last 4 bytes count from 0
        try {
            Cipher aes = Cipher.getInstance("AES/CTR/NoPadding");
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(counter));
            return aes;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-CTR is not available", e);
        }
    }
}
