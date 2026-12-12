package sfi;

/** Key files: exactly 64 hex characters, optionally followed by {@code \n} or {@code \r\n}. */
public final class KeyFile {
    /** Largest key file read: 64 hex characters plus a line ending, with room. */
    public static final int MAX_BYTES = 128;
    public static final int KEY_BYTES = 32;
    private static final String MESSAGE = "key file must hold 64 hex characters";

    private KeyFile() {}

    /** Decodes a key file into the 32-byte master key. Never echoes the input. */
    public static byte[] parse(byte[] text) throws SfiException {
        if (text == null || text.length > MAX_BYTES) {
            throw invalid();
        }
        int n = text.length;
        if (n >= 2 && text[n - 2] == '\r' && text[n - 1] == '\n') {
            n -= 2;
        } else if (n >= 1 && text[n - 1] == '\n') {
            n -= 1;
        }
        if (n != 2 * KEY_BYTES) {
            throw invalid();
        }
        byte[] key = new byte[KEY_BYTES];
        for (int i = 0; i < KEY_BYTES; i++) {
            int hi = hexValue(text[2 * i]);
            int lo = hexValue(text[2 * i + 1]);
            if (hi < 0 || lo < 0) {
                java.util.Arrays.fill(key, (byte) 0);
                throw invalid();
            }
            key[i] = (byte) (hi << 4 | lo);
        }
        return key;
    }

    private static int hexValue(byte b) {
        if (b >= '0' && b <= '9') return b - '0';
        if (b >= 'a' && b <= 'f') return b - 'a' + 10;
        if (b >= 'A' && b <= 'F') return b - 'A' + 10;
        return -1;
    }

    private static SfiException invalid() {
        return new SfiException(SfiException.Reason.INVALID_KEY_FILE, MESSAGE);
    }
}
