package strokepack.sfi;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Builds a stroke stream field by field, right or wrong, and signs it as a
 * faulty writer with the key could. Shares no code with the reader but Suite.
 */
record Writer(List<Integer> trits) {
    static final byte[] KEY = new byte[32];
    static final byte[] NONCE = "twelve bytes".getBytes(StandardCharsets.US_ASCII);

    static {
        Arrays.fill(KEY, (byte) 9);
    }

    static Writer empty() {
        return new Writer(List.of());
    }

    /** One language, then the given code points. */
    static Writer start(String language, int... codePoints) {
        Writer w = empty().push(0, 4).language(language).push(codePoints.length - 1, 11);
        for (int cp : codePoints) {
            w = w.push(cp, 13);
        }
        return w;
    }

    /** "a" and "ab" in English. */
    static Writer sample() {
        return start("en", 'a', 'b').push(0, 3).push(0, 1).push(1, 3).push(0, 1).push(1, 1);
    }

    /** English and French, then a list of one character. */
    static Writer two(int codePoint) {
        return empty().push(1, 4).language("en").language("fr").push(0, 11).push(codePoint, 13);
    }

    Writer push(int value, int width) {
        List<Integer> out = new ArrayList<>(trits);
        int rest = value;
        for (int i = 0; i < width; i++) {
            out.add(trits.size(), rest % 3);
            rest /= 3;
        }
        return new Writer(out);
    }

    Writer language(String code) {
        Writer w = push(code.length() - 2, 1);
        for (char c : code.toCharArray()) {
            w = w.push(c - 'a', 3);
        }
        return w;
    }

    Writer withoutLast() {
        return new Writer(trits.subList(0, trits.size() - 1));
    }

    private static byte[] mac(Suite suite, byte[] key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(suite.hmac());
        mac.init(new SecretKeySpec(key, suite.hmac()));
        return mac.doFinal(data);
    }

    private static byte[] derive(Suite suite, String purpose, int length) throws GeneralSecurityException {
        byte[] secret = mac(suite, new byte[suite.tagBytes()], KEY);
        String info = "strokepack/index/v3/" + purpose + "/" + suite.label() + "\1";
        return Arrays.copyOf(mac(suite, secret, info.getBytes(StandardCharsets.US_ASCII)), length);
    }

    byte[] packed(Suite suite) throws GeneralSecurityException {
        Cipher aes = Cipher.getInstance("AES/CTR/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(derive(suite, "enc", 32), "AES"),
                new IvParameterSpec(Arrays.copyOf(NONCE, 16)));
        List<Integer> secret = new ArrayList<>();
        for (byte b : aes.doFinal(new byte[2 * trits.size() + 64])) {
            int v = Byte.toUnsignedInt(b);
            if (v < 243) {
                secret.addAll(List.of(v / 81, v / 27 % 3, v / 9 % 3, v / 3 % 3, v % 3));
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int at = 0; at < trits.size(); at += 5) {
            int b = 0;
            for (int i = at; i < at + 5; i++) {
                b = b * 3 + (i < trits.size() ? (trits.get(i) + secret.get(i)) % 3 : 0);
            }
            out.write(b);
        }
        return out.toByteArray();
    }

    static byte[] sign(Suite suite, int words, int trits, byte[] packed) throws GeneralSecurityException {
        byte[] file = ByteBuffer.allocate(25 + packed.length)
                .put(new byte[] {'S', 'F', 'I', 3, (byte) suite.id()})
                .putInt(words).putInt(trits).put(NONCE).put(packed).array();
        byte[] tag = mac(suite, derive(suite, "mac", suite.tagBytes()), file);
        return ByteBuffer.allocate(file.length + tag.length).put(file).put(tag).array();
    }

    byte[] seal(Suite suite, int words) throws GeneralSecurityException {
        return sign(suite, words, trits.size(), packed(suite));
    }
}
