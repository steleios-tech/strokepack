package strokepack.sfi;

/** The file that holds the master key. */
public final class KeyFile {
    public static final int MAX_BYTES = 128;
    static final int KEY_BYTES = 32;

    private KeyFile() {}

    /** Exactly 64 ASCII hex characters, then at most one line ending. */
    public static byte[] parse(byte[] data) throws SfiException {
        int end = data.length;
        if (end > 0 && data[end - 1] == '\n') {
            end--;
            if (end > 0 && data[end - 1] == '\r') {
                end--;
            }
        }
        if (end != 2 * KEY_BYTES) {
            throw SfiException.keyFile();
        }
        byte[] key = new byte[KEY_BYTES];
        for (int i = 0; i < KEY_BYTES; i++) {
            key[i] = (byte) (hexValue(data[2 * i]) << 4 | hexValue(data[2 * i + 1]));
        }
        return key;
    }

    /** Character.digit would also accept digits of other scripts. */
    private static int hexValue(byte c) throws SfiException {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        throw SfiException.keyFile();
    }
}
