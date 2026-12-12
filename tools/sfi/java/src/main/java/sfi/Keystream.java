package sfi;

import javax.crypto.Cipher;

/**
 * Keystream trits for one (encKey, nonce): the suite's keystream bytes, bytes
 * 243 and above skipped (rejection sampling keeps every trit uniform), each
 * other byte giving 5 trits, most significant first. Generated lazily.
 */
final class Keystream {
    private static final int CHUNK = 64 * 1024;

    private final Cipher cipher;
    private final byte[] zeros = new byte[CHUNK];
    private byte[] buffer = new byte[0];
    private int at;
    private final byte[] group = new byte[Trits.TRITS_PER_BYTE];
    private int groupAt = Trits.TRITS_PER_BYTE;

    Keystream(Cipher cipher) {
        this.cipher = cipher;
    }

    /** The next raw keystream byte (0 - 255). */
    int nextByte() {
        if (at == buffer.length) {
            byte[] next = cipher.update(zeros);
            if (next == null || next.length == 0) {
                throw new IllegalStateException("stream cipher produced no output");
            }
            java.util.Arrays.fill(buffer, (byte) 0);
            buffer = next;
            at = 0;
        }
        return buffer[at++] & 0xff;
    }

    /** The next keystream trit (0, 1 or 2). */
    int nextTrit() {
        if (groupAt == Trits.TRITS_PER_BYTE) {
            int b;
            do {
                b = nextByte();
            } while (b >= Trits.BYTE_STATES);
            Trits.digits(b, group);
            groupAt = 0;
        }
        return group[groupAt++];
    }
}
