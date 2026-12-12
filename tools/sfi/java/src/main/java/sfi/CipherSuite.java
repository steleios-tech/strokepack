package sfi;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.stream.Collectors;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The cipher suites of spec §5: keystream, hash (HKDF and HMAC), tag length
 * and MAC key label. Ids are never reused.
 */
public enum CipherSuite {
    /** AES-256-CTR, initial counter block nonce || 00000000, big-endian increment. */
    AES_256_CTR(1, "aes-256-ctr", "HmacSHA256", 32, "mac") {
        @Override
        Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException {
            return aesCtr(key, nonce);
        }
    },
    /** ChaCha20 (RFC 8439) with a 96-bit nonce and the block counter starting at 0. */
    CHACHA20(2, "chacha20", "HmacSHA256", 32, "mac") {
        @Override
        Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance("ChaCha20");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"),
                    new ChaCha20ParameterSpec(nonce, 0));
            return c;
        }
    },
    /** AES-256-CTR with HKDF-SHA384 and HMAC-SHA384 (48-byte tag). */
    AES_256_CTR_SHA384(3, "aes-256-ctr-sha384", "HmacSHA384", 48, "mac/aes-256-ctr-sha384") {
        @Override
        Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException {
            return aesCtr(key, nonce);
        }
    },
    /** AES-256-CTR with HKDF-SHA512 and HMAC-SHA512 (64-byte tag). */
    AES_256_CTR_SHA512(4, "aes-256-ctr-sha512", "HmacSHA512", 64, "mac/aes-256-ctr-sha512") {
        @Override
        Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException {
            return aesCtr(key, nonce);
        }
    };

    private final int id;
    private final String suiteName;
    private final String hmac;
    private final int tagBytes;
    private final String macLabel;

    CipherSuite(int id, String suiteName, String hmac, int tagBytes, String macLabel) {
        this.id = id;
        this.suiteName = suiteName;
        this.hmac = hmac;
        this.tagBytes = tagBytes;
        this.macLabel = macLabel;
    }

    private static Cipher aesCtr(byte[] key, byte[] nonce) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        byte[] iv = Arrays.copyOf(nonce, 16); // last 4 bytes: counter from 0
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c;
    }

    public int id() {
        return id;
    }

    /** The name used in the HKDF label, e.g. {@code chacha20}. */
    public String suiteName() {
        return suiteName;
    }

    /** The JCA name of the suite's HMAC, e.g. {@code HmacSHA384} (also used by HKDF). */
    public String hmac() {
        return hmac;
    }

    /** The tag length: the full HMAC output, never truncated (also the MAC key length). */
    public int tagBytes() {
        return tagBytes;
    }

    /** The HKDF label of the MAC key, after the KDF prefix. */
    String macLabel() {
        return macLabel;
    }

    /** A fresh cipher whose output for zero input is the keystream. */
    abstract Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException;

    public static Optional<CipherSuite> byId(int id) {
        for (CipherSuite s : values()) {
            if (s.id == id) return Optional.of(s);
        }
        return Optional.empty();
    }

    public static CipherSuite byName(String name) throws SfiException {
        for (CipherSuite s : values()) {
            if (s.suiteName.equals(name)) return s;
        }
        throw SfiException.argument("cipher must be one of: "
                + Arrays.stream(values()).map(CipherSuite::suiteName).collect(Collectors.joining(", ")));
    }
}
