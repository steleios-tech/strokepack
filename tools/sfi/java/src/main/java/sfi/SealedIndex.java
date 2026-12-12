package sfi;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

/**
 * Reads sealed flat index files (SFI v2, docs/sfi/README.md): header checks,
 * then the tag in constant time, then decryption in memory, then full
 * validation of the decrypted stream.
 */
public final class SealedIndex {
    static final byte[] MAGIC = {0x53, 0x46, 0x49}; // "SFI"
    static final int VERSION = 2;
    /** Magic, version, suite, language length. */
    static final int FIXED = 6;
    public static final int MAX_WORDS = 5_000_000;
    public static final int MAX_ALPHABET = Trits.BYTE_STATES;
    static final int ALPHABET_SIZE_TRITS = 5;
    static final int LENGTH_TRITS = 3;
    static final int POSITION_TRITS = 5;
    /** Smallest word: length (3 trits) plus one position (5 trits). */
    private static final int MIN_WORD_TRITS = LENGTH_TRITS + POSITION_TRITS;
    public static final long MAX_TRITS = ALPHABET_SIZE_TRITS
            + (long) MAX_ALPHABET * Trits.STROKES
            + (long) MAX_WORDS * (LENGTH_TRITS + FlatIndex.MAX_WORD_LENGTH * POSITION_TRITS);

    private SealedIndex() {}

    /** The visible header of a sealed file. */
    record Header(CipherSuite suite, String language, int words, int trits, int nonceAt, int headerBytes) {}

    /** Opens a sealed index with a 32-byte master key. */
    public static OpenedIndex open(byte[] file, byte[] masterKey) throws SfiException {
        if (file == null) {
            throw SfiException.header("no data");
        }
        Header h = parseHeader(file);
        SurfaceCipher cipher = new SurfaceCipher(masterKey, h.suite());
        int bodyLen = file.length - h.suite().tagBytes();
        if (!cipher.verify(file, bodyLen)) {
            throw SfiException.damaged(SfiException.Reason.TAG_MISMATCH);
        }
        checkPacking(file, h.headerBytes(), bodyLen, h.trits());
        byte[] nonce = Arrays.copyOfRange(file, h.nonceAt(), h.nonceAt() + SurfaceCipher.NONCE_BYTES);
        PlainReader r = new PlainReader(file, h.headerBytes(), h.trits(), cipher.keystream(nonce));
        return new OpenedIndex(readIndex(r, h.words()), h.language(), h.suite());
    }

    static Header parseHeader(byte[] file) throws SfiException {
        if (file.length < FIXED || file[0] != MAGIC[0] || file[1] != MAGIC[1] || file[2] != MAGIC[2]) {
            throw SfiException.header("wrong magic");
        }
        int version = file[3] & 0xff;
        if (version != VERSION) {
            throw SfiException.header("unknown version " + version);
        }
        int suiteId = file[4] & 0xff;
        Optional<CipherSuite> suite = CipherSuite.byId(suiteId);
        if (suite.isEmpty()) {
            throw SfiException.header("unknown cipher suite " + suiteId);
        }
        int langLen = file[5] & 0xff;
        int headerBytes = FIXED + langLen + 8 + SurfaceCipher.NONCE_BYTES;
        int tagBytes = suite.get().tagBytes();
        if (file.length < headerBytes + tagBytes) {
            throw SfiException.header("too short");
        }
        if (langLen < 2 || langLen > 3) {
            throw SfiException.header("bad language");
        }
        for (int i = 0; i < langLen; i++) {
            int c = file[FIXED + i] & 0xff;
            if (c < 'a' || c > 'z') {
                throw SfiException.header("bad language");
            }
        }
        String language = new String(file, FIXED, langLen, StandardCharsets.US_ASCII);
        int at = FIXED + langLen;
        long words = u32(file, at);
        long trits = u32(file, at + 4);
        if (words < 1 || words > MAX_WORDS) {
            throw SfiException.header("bad word count");
        }
        if (trits > MAX_TRITS) {
            throw SfiException.header("stroke stream too long");
        }
        if (file.length != headerBytes + Trits.packedBytes(trits) + tagBytes) {
            throw SfiException.header("length does not match the header");
        }
        return new Header(suite.get(), language, (int) words, (int) trits, at + 8, headerBytes);
    }

    private static long u32(byte[] b, int at) {
        return (b[at] & 0xffL) << 24 | (b[at + 1] & 0xffL) << 16 | (b[at + 2] & 0xffL) << 8 | (b[at + 3] & 0xffL);
    }

    /** Spec §4: every byte below 243 and every padding trit zero. */
    private static void checkPacking(byte[] file, int from, int to, int trits) throws SfiException {
        for (int i = from; i < to; i++) {
            if ((file[i] & 0xff) >= Trits.BYTE_STATES) {
                throw SfiException.damaged(SfiException.Reason.BAD_PACKING);
            }
        }
        int used = trits % Trits.TRITS_PER_BYTE;
        if (used != 0) {
            int last = file[to - 1] & 0xff;
            for (int k = used; k < Trits.TRITS_PER_BYTE; k++) {
                if (Trits.digit(last, k) != 0) {
                    throw SfiException.damaged(SfiException.Reason.BAD_PACKING);
                }
            }
        }
    }

    /** Decrypts the ciphertext trit by trit: p = (c - k) mod 3. */
    private static final class PlainReader {
        private final byte[] file;
        private final int start;
        private final int total;
        private final Keystream keystream;
        private int pos;

        PlainReader(byte[] file, int start, int total, Keystream keystream) {
            this.file = file;
            this.start = start;
            this.total = total;
            this.keystream = keystream;
        }

        int read(int width) throws SfiException {
            if (width > total - pos) {
                throw SfiException.damaged(SfiException.Reason.STREAM_ENDS_EARLY);
            }
            int v = 0;
            for (int i = 0; i < width; i++, pos++) {
                int c = Trits.digit(file[start + pos / Trits.TRITS_PER_BYTE] & 0xff, pos % Trits.TRITS_PER_BYTE);
                v = v * 3 + (c + 3 - keystream.nextTrit()) % 3;
            }
            return v;
        }

        boolean atEnd() {
            return pos == total;
        }
    }

    private static FlatIndex readIndex(PlainReader r, int words) throws SfiException {
        int size = r.read(ALPHABET_SIZE_TRITS) + 1;
        int[] alphabet = new int[size];
        for (int i = 0; i < size; i++) {
            alphabet[i] = r.read(Trits.STROKES);
            if (i > 0 && alphabet[i] <= alphabet[i - 1]) {
                throw SfiException.damaged(SfiException.Reason.ALPHABET_NOT_SORTED);
            }
        }
        for (int cp : alphabet) {
            if (!LanguagePlane.contains(cp)) {
                throw SfiException.damaged(SfiException.Reason.ALPHABET_OFF_PLANE);
            }
        }
        // The word count is authenticated, but bound allocations by the stream anyway.
        int[] offsets = new int[Math.min(words, r.total / MIN_WORD_TRITS) + 1];
        byte[] chars = new byte[Math.max(16, Math.min(r.total / POSITION_TRITS, 1 << 16))];
        int used = 0;
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < words; i++) {
            int len = r.read(LENGTH_TRITS) + 1;
            if (len > FlatIndex.MAX_WORD_LENGTH) {
                throw SfiException.damaged(SfiException.Reason.WORD_TOO_LONG);
            }
            if (used + len > chars.length) {
                chars = Arrays.copyOf(chars, Math.max(used + len, chars.length * 2));
            }
            for (int k = 0; k < len; k++) {
                int p = r.read(POSITION_TRITS);
                if (p >= size) {
                    throw SfiException.damaged(SfiException.Reason.POSITION_OUT_OF_RANGE);
                }
                chars[used + k] = (byte) p;
            }
            // Positions 0-242 map one-to-one onto ISO-8859-1 chars: a cheap exact key.
            if (!seen.add(new String(chars, used, len, StandardCharsets.ISO_8859_1))) {
                throw SfiException.damaged(SfiException.Reason.DUPLICATE_WORD);
            }
            used += len;
            if (i + 1 >= offsets.length) {
                // Cannot happen: each word reads at least MIN_WORD_TRITS trits.
                throw SfiException.damaged(SfiException.Reason.STREAM_ENDS_EARLY);
            }
            offsets[i + 1] = used;
        }
        if (!r.atEnd()) {
            throw SfiException.damaged(SfiException.Reason.TRAILING_TRITS);
        }
        return new FlatIndex(alphabet, Arrays.copyOf(chars, used), offsets);
    }
}
