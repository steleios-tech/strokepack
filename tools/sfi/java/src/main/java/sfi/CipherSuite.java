package sfi;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.stream.Collectors;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The stream ciphers of spec §5. Ids are never reused. */
public enum CipherSuite {
    /** AES-256-CTR, initial counter block nonce || 00000000, big-endian increment. */
    AES_256_CTR(1, "aes-256-ctr") {
        @Override
        Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            byte[] iv = Arrays.copyOf(nonce, 16); // last 4 bytes: counter from 0
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return c;
        }
    },
    /** ChaCha20 (RFC 8439) with a 96-bit nonce and the block counter starting at 0. */
    CHACHA20(2, "chacha20") {
        @Override
        Cipher open(byte[] key, byte[] nonce) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance("ChaCha20");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"),
                    new ChaCha20ParameterSpec(nonce, 0));
            return c;
        }
    };

    private final int id;
    private final String suiteName;

    CipherSuite(int id, String suiteName) {
        this.id = id;
        this.suiteName = suiteName;
    }

    public int id() {
        return id;
    }

    /** The name used in the HKDF label, e.g. {@code chacha20}. */
    public String suiteName() {
        return suiteName;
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
