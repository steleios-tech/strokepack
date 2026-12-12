package sfi;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Test-only writer: seals arbitrary (even invalid) stroke streams with a valid
 * tag, so the reader's post-decryption validation can be exercised.
 */
final class TestSealer {
    private TestSealer() {}

    /** Collects plain trits. */
    static final class Stream {
        private final ByteArrayOutputStream trits = new ByteArrayOutputStream();

        Stream write(int value, int width) {
            byte[] d = new byte[width];
            for (int i = width - 1; i >= 0; i--) {
                d[i] = (byte) (value % 3);
                value /= 3;
            }
            if (value != 0) throw new IllegalArgumentException("value does not fit");
            trits.writeBytes(d);
            return this;
        }

        byte[] toTrits() {
            return trits.toByteArray();
        }
    }

    /** The plain stream of an alphabet and words given as alphabet positions. */
    static Stream stream(int[] alphabet, List<int[]> words) {
        Stream s = new Stream().write(alphabet.length - 1, 5);
        for (int cp : alphabet) s.write(cp, 13);
        for (int[] w : words) {
            s.write(w.length - 1, 3);
            for (int p : w) s.write(p, 5);
        }
        return s;
    }

    static int[] positions(int[] alphabet, String word) {
        return word.codePoints().map(cp -> {
            for (int i = 0; i < alphabet.length; i++) if (alphabet[i] == cp) return i;
            throw new IllegalArgumentException("not in alphabet");
        }).toArray();
    }

    static byte[] seal(CipherSuite suite, byte[] key, String lang, long wordsField, byte[] plain, byte[] nonce)
            throws SfiException {
        SurfaceCipher cipher = new SurfaceCipher(key, suite);
        Keystream ks = cipher.keystream(nonce);
        byte[] ct = new byte[plain.length];
        for (int i = 0; i < plain.length; i++) ct[i] = (byte) ((plain[i] + ks.nextTrit()) % 3);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] langBytes = lang.getBytes(StandardCharsets.ISO_8859_1);
        out.writeBytes(new byte[] {0x53, 0x46, 0x49, 2, (byte) suite.id(), (byte) langBytes.length});
        out.writeBytes(langBytes);
        out.writeBytes(u32(wordsField));
        out.writeBytes(u32(plain.length));
        out.writeBytes(nonce);
        for (int i = 0; i < ct.length; i += 5) {
            int b = 0;
            for (int k = 0; k < 5; k++) b = b * 3 + (i + k < ct.length ? ct[i + k] : 0);
            out.write(b);
        }
        byte[] body = out.toByteArray();
        out.writeBytes(cipher.tag(body, 0, body.length));
        return out.toByteArray();
    }

    static byte[] seal(CipherSuite suite, byte[] key, int[] alphabet, List<String> words) throws SfiException {
        List<int[]> pos = words.stream().map(w -> positions(alphabet, w)).toList();
        return seal(suite, key, "en", words.size(), stream(alphabet, pos).toTrits(), new byte[12]);
    }

    /** Recomputes the tag of a (modified) file with the suite its header names. */
    static byte[] retag(byte[] file, byte[] key) throws SfiException {
        CipherSuite suite = CipherSuite.byId(file[4] & 0xff).orElseThrow();
        byte[] out = file.clone();
        int body = out.length - suite.tagBytes();
        System.arraycopy(new SurfaceCipher(key, suite).tag(out, 0, body), 0, out, body, suite.tagBytes());
        return out;
    }

    private static byte[] u32(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }
}
