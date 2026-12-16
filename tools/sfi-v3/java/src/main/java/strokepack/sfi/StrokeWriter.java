package strokepack.sfi;

import javax.crypto.Cipher;

/**
 * Encrypts strokes as they are written, so the plain stream is never in
 * memory, and packs them five to a byte. The opposite of {@link StrokeReader}.
 */
final class StrokeWriter {
    private final byte[] packed;
    private int packedAt;
    private final byte[] group = new byte[Trits.PER_BYTE];
    private int groupAt;
    private final SecretStrokes secret;
    private final byte[] secretGroup = new byte[Trits.PER_BYTE];

    /**
     * @param count how many strokes will be written
     * @param aes a keystream whose nonce was never used before
     */
    StrokeWriter(int count, Cipher aes) {
        packed = new byte[Trits.packedBytes(count)];
        secret = new SecretStrokes(aes);
    }

    /** Writes a number as exactly {@code width} strokes, most significant first. */
    void write(int value, int width) {
        int power = 1;
        for (int i = 1; i < width; i++) {
            power *= 3;
        }
        for (int i = 0; i < width; i++) {
            group[groupAt++] = (byte) (value / power % 3);
            power /= 3;
            if (groupAt == Trits.PER_BYTE) {
                flush();
            }
        }
    }

    /** The packed strokes; a last partial group is padded with 0. */
    byte[] finish() {
        if (groupAt > 0) {
            flush();
        }
        return packed;
    }

    private void flush() {
        secret.next(secretGroup);
        int b = 0;
        for (int i = 0; i < Trits.PER_BYTE; i++) {
            b = b * 3 + (i < groupAt ? (group[i] + secretGroup[i]) % 3 : 0);
        }
        packed[packedAt++] = (byte) b;
        groupAt = 0;
    }
}
