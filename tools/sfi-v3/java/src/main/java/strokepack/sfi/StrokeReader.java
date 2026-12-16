package strokepack.sfi;

import javax.crypto.Cipher;

/**
 * Decrypts strokes as they are read, so the plain stream is never in memory,
 * and reads them as fixed-width base-3 numbers. Make one only after the tag
 * has been verified.
 */
final class StrokeReader {
    private final byte[] packed;
    private int packedAt;
    private int remaining;
    private final byte[] group = new byte[Trits.PER_BYTE];
    private int groupAt = Trits.PER_BYTE;

    private final SecretStrokes secret;
    private final byte[] secretGroup = new byte[Trits.PER_BYTE];

    StrokeReader(byte[] packed, int count, Cipher aes) throws SfiException {
        Trits.checkPacked(packed, count);
        this.packed = packed;
        this.remaining = count;
        this.secret = new SecretStrokes(aes);
    }

    /** The next {@code width} strokes, at most 13, as a number; 0 for none. */
    int read(int width) throws SfiException {
        if (width > remaining) {
            throw SfiException.badContents("stroke stream ends early");
        }
        remaining -= width;
        int value = 0;
        for (int i = 0; i < width; i++) {
            if (groupAt == Trits.PER_BYTE) {
                nextGroup();
            }
            value = value * 3 + group[groupAt++];
        }
        return value;
    }

    boolean finished() {
        return remaining == 0;
    }

    private void nextGroup() {
        Trits.split(Byte.toUnsignedInt(packed[packedAt++]), group);
        secret.next(secretGroup);
        for (int i = 0; i < Trits.PER_BYTE; i++) {
            group[i] = (byte) ((group[i] + 3 - secretGroup[i]) % 3);
        }
        groupAt = 0;
    }
}
