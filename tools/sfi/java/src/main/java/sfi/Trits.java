package sfi;

/** Base-3 helpers: packing (spec §4) and the 13 strokes of a code point (§1). */
final class Trits {
    static final int TRITS_PER_BYTE = 5;
    /** 3^5: packed bytes are 0 - 242. */
    static final int BYTE_STATES = 243;
    static final int STROKES = 13;

    private Trits() {}

    /** Trit {@code k} (0 = most significant) of a packed byte 0 - 242. */
    static int digit(int b, int k) {
        for (int i = TRITS_PER_BYTE - 1; i > k; i--) {
            b /= 3;
        }
        return b % 3;
    }

    /** The 5 trits of a packed byte, most significant first. */
    static void digits(int b, byte[] out) {
        for (int i = TRITS_PER_BYTE - 1; i >= 0; i--) {
            out[i] = (byte) (b % 3);
            b /= 3;
        }
    }

    /** A code point's 13 strokes as digits 0-2, most significant first. */
    static byte[] strokeDigits(int cp) {
        byte[] d = new byte[STROKES];
        for (int i = STROKES - 1; i >= 0; i--) {
            d[i] = (byte) (cp % 3);
            cp /= 3;
        }
        return d;
    }

    static long packedBytes(long trits) {
        return (trits + TRITS_PER_BYTE - 1) / TRITS_PER_BYTE;
    }
}
