package strokepack.sfi;

/** Trits (base-3 digits), five to a byte. */
final class Trits {
    static final int PER_BYTE = 5;
    /** Per character: 3^13 is more than 0x10FFFF. */
    static final int STROKES = 13;
    /** 3^5: a packed byte is always below this. */
    static final int BYTE_STATES = 243;

    private Trits() {}

    static int packedBytes(int count) {
        return (count + PER_BYTE - 1) / PER_BYTE;
    }

    /** The fewest trits that can number {@code count} things; none for a single one. */
    static int widthFor(int count) {
        int width = 0;
        for (long states = 1; states < count; states *= 3) {
            width++;
        }
        return width;
    }

    /** Writes the 5 trits of a byte below 243, most significant first. */
    static void split(int b, byte[] out) {
        int rest = b;
        for (int i = PER_BYTE - 1; i >= 0; i--) {
            out[i] = (byte) (rest % 3);
            rest /= 3;
        }
    }

    /** Refuses bytes of 243 or more and padding that is not 0. */
    static void checkPacked(byte[] packed, int count) throws SfiException {
        if (packed.length != packedBytes(count)) {
            throw SfiException.invalidArgument("packed length does not match the trit count");
        }
        for (byte b : packed) {
            if (Byte.toUnsignedInt(b) >= BYTE_STATES) {
                throw SfiException.badContents("a byte is not a packed trit group");
            }
        }
        if (packed.length == 0) {
            return;
        }
        int last = Byte.toUnsignedInt(packed[packed.length - 1]);
        for (int padding = packed.length * PER_BYTE - count; padding > 0; padding--) {
            if (last % 3 != 0) {
                throw SfiException.badContents("padding is not zero");
            }
            last /= 3;
        }
    }
}
