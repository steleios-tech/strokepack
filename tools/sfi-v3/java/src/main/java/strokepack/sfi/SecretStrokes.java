package strokepack.sfi;

import javax.crypto.Cipher;
import javax.crypto.ShortBufferException;

/** The endless keystream, as groups of five strokes. */
final class SecretStrokes {
    private static final int CHUNK = 64 * 1024;

    private final Cipher aes;
    private final byte[] zeros = new byte[CHUNK];
    private final byte[] bytes = new byte[CHUNK];
    private int at = CHUNK;

    /** @param aes from {@link IndexCipher#keystream} */
    SecretStrokes(Cipher aes) {
        this.aes = aes;
    }

    /** Fills a group. Skipping bytes of 243 and above keeps every stroke uniform. */
    void next(byte[] group) {
        while (true) {
            if (at == CHUNK) {
                refill();
            }
            int b = Byte.toUnsignedInt(bytes[at++]);
            if (b < Trits.BYTE_STATES) {
                Trits.split(b, group);
                return;
            }
        }
    }

    private void refill() {
        try {
            if (aes.update(zeros, 0, CHUNK, bytes) != CHUNK) {
                throw new IllegalStateException("AES-256-CTR gave a short block");
            }
        } catch (ShortBufferException e) {
            throw new IllegalStateException(e);
        }
        at = 0;
    }
}
