package strokepack.sfi;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Writes and opens sealed indexes (docs/index-format.md). */
public final class SealedIndex {
    private static final int VERSION = 3;
    private static final int HEADER_BYTES = 25;
    private static final int NONCE_AT = 13;
    static final int MAX_WORDS = 5_000_000;
    static final int MAX_TRITS = 1_000_000_000;
    /** Check a file's size against this before reading it into memory. */
    public static final int MAX_FILE_BYTES = HEADER_BYTES + MAX_TRITS / Trits.PER_BYTE + 64;

    private static final int LANGUAGE_COUNT_TRITS = 4;
    private static final int LETTER_TRITS = 3;
    private static final int ALPHABET_COUNT_TRITS = 11;
    private static final int LENGTH_TRITS = 3;

    private SealedIndex() {}

    /** Reads the header without a key. */
    public static SealedInfo info(byte[] file) throws SfiException {
        if (file.length < HEADER_BYTES) {
            throw SfiException.notSealedIndex("too short");
        }
        if (file[0] != 'S' || file[1] != 'F' || file[2] != 'I') {
            throw SfiException.notSealedIndex("wrong magic");
        }
        int version = Byte.toUnsignedInt(file[3]);
        if (version != VERSION) {
            throw SfiException.notSealedIndex("unsupported version " + version);
        }
        int id = Byte.toUnsignedInt(file[4]);
        Suite suite = Suite.byId(id);
        if (suite == null) {
            throw SfiException.notSealedIndex("unknown cipher suite " + id);
        }
        ByteBuffer header = ByteBuffer.wrap(file); // big-endian
        long words = Integer.toUnsignedLong(header.getInt(5));
        if (words < 1 || words > MAX_WORDS) {
            throw SfiException.notSealedIndex("bad word count");
        }
        long trits = Integer.toUnsignedLong(header.getInt(9));
        if (trits > MAX_TRITS) {
            throw SfiException.notSealedIndex("stroke stream too long");
        }
        if (file.length != HEADER_BYTES + Trits.packedBytes((int) trits) + suite.tagBytes()) {
            throw SfiException.notSealedIndex("length does not match the header");
        }
        return new SealedInfo(suite, (int) words, (int) trits);
    }

    /**
     * The bytes of an .sfi file. Each call takes a new random nonce from the
     * operating system, so two files never look alike.
     */
    public static byte[] seal(WordIndex index, byte[] key, Suite suite) throws SfiException {
        byte[] nonce = new byte[IndexCipher.NONCE_BYTES];
        new SecureRandom().nextBytes(nonce);
        return seal(index, key, suite, nonce);
    }

    /** Must never be given the same nonce twice with one key. Only tests pin it. */
    static byte[] seal(WordIndex index, byte[] key, Suite suite, byte[] nonce) throws SfiException {
        IndexCipher cipher = new IndexCipher(key, suite);
        List<String> languages = Arrays.stream(index.languages()).distinct().sorted().toList();
        int[] characters = index.characters();
        int[] alphabet = Arrays.stream(characters).distinct().sorted().toArray();
        int languageWidth = Trits.widthFor(languages.size());
        int width = Trits.widthFor(alphabet.length);

        long trits = LANGUAGE_COUNT_TRITS + ALPHABET_COUNT_TRITS + (long) alphabet.length * Trits.STROKES
                + (long) index.size() * (languageWidth + LENGTH_TRITS) + (long) index.letterCount() * width;
        for (String code : languages) {
            trits += 1 + (long) code.length() * LETTER_TRITS;
        }
        if (trits > MAX_TRITS) {
            throw SfiException.invalidArgument("the index is too large to seal");
        }

        StrokeWriter out = new StrokeWriter((int) trits, cipher.keystream(nonce));
        out.write(languages.size() - 1, LANGUAGE_COUNT_TRITS);
        Map<String, Integer> languageAt = new HashMap<>();
        for (String code : languages) {
            languageAt.put(code, languageAt.size());
            out.write(code.length() - 2, 1);
            for (byte letter : code.getBytes(StandardCharsets.US_ASCII)) {
                out.write(letter - 'a', LETTER_TRITS);
            }
        }
        out.write(alphabet.length - 1, ALPHABET_COUNT_TRITS);
        for (int codePoint : alphabet) {
            out.write(codePoint, Trits.STROKES);
        }
        // Each letter's number in the file.
        int[] numbers = Arrays.stream(characters).map(c -> Arrays.binarySearch(alphabet, c)).toArray();
        String[] own = index.languages();
        for (int i = 0; i < index.size(); i++) {
            out.write(languageAt.get(own[i]), languageWidth);
            out.write(index.length(i) - 1, LENGTH_TRITS);
            for (int k = 0; k < index.length(i); k++) {
                out.write(numbers[index.letter(i, k)], width);
            }
        }

        byte[] packed = out.finish();
        ByteBuffer file = ByteBuffer.allocate(HEADER_BYTES + packed.length + suite.tagBytes());
        file.put(new byte[] {'S', 'F', 'I', VERSION, (byte) suite.id()});
        file.putInt(index.size()).putInt((int) trits).put(nonce).put(packed);
        return file.put(cipher.tag(file.array(), file.position())).array();
    }

    /** Checks the header, then the tag, and only then decrypts and validates. */
    public static WordIndex open(byte[] file, byte[] key) throws SfiException {
        // A private copy, so that no other thread can change it after the check.
        byte[] data = file.clone();
        SealedInfo info = info(data);
        IndexCipher cipher = new IndexCipher(key, info.suite());
        if (!cipher.verify(data)) {
            throw SfiException.wrongKeyOrDamaged();
        }
        byte[] nonce = Arrays.copyOfRange(data, NONCE_AT, NONCE_AT + IndexCipher.NONCE_BYTES);
        byte[] packed = Arrays.copyOfRange(data, HEADER_BYTES, data.length - info.suite().tagBytes());
        return readStream(
                new StrokeReader(packed, info.trits(), cipher.keystream(nonce)), info.words());
    }

    /** A good tag proves who wrote the stream, not that it is right. */
    private static WordIndex readStream(StrokeReader in, int words) throws SfiException {
        List<String> languages = readLanguages(in);
        int[] alphabet = readAlphabet(in);
        int languageWidth = Trits.widthFor(languages.size());
        int width = Trits.widthFor(alphabet.length);

        WordIndex.Builder index = new WordIndex.Builder();
        for (int i = 0; i < words; i++) {
            int language = in.read(languageWidth);
            int length = in.read(LENGTH_TRITS) + 1;
            if (language >= languages.size()) {
                throw SfiException.badContents("bad language number");
            }
            if (length > PlaneTable.MAX_WORD_LENGTH) {
                throw SfiException.badContents("word is too long");
            }
            int[] word = new int[length];
            for (int k = 0; k < length; k++) {
                int at = in.read(width);
                if (at >= alphabet.length) {
                    throw SfiException.badContents("bad character number");
                }
                word[k] = alphabet[at];
            }
            if (!index.add(word, languages.get(language))) {
                throw SfiException.badContents("repeats a word");
            }
        }
        if (!in.finished()) {
            throw SfiException.badContents("strokes left over");
        }
        return index.build();
    }

    private static List<String> readLanguages(StrokeReader in) throws SfiException {
        int count = in.read(LANGUAGE_COUNT_TRITS) + 1;
        List<String> languages = new ArrayList<>();
        String previous = "";
        for (int i = 0; i < count; i++) {
            int length = in.read(1) + 2;
            if (length > 3) {
                throw SfiException.badContents("bad language code");
            }
            StringBuilder code = new StringBuilder();
            for (int k = 0; k < length; k++) {
                int letter = in.read(LETTER_TRITS);
                if (letter > 25) {
                    throw SfiException.badContents("bad language code");
                }
                code.append((char) ('a' + letter));
            }
            String language = code.toString();
            if (language.compareTo(previous) <= 0) {
                throw SfiException.badContents("languages are not in order");
            }
            languages.add(language);
            previous = language;
        }
        return languages;
    }

    private static int[] readAlphabet(StrokeReader in) throws SfiException {
        int count = in.read(ALPHABET_COUNT_TRITS) + 1;
        if (count > WordIndex.MAX_LETTERS) {
            throw SfiException.badContents("too many characters");
        }
        int[] alphabet = new int[count];
        int previous = -1;
        for (int i = 0; i < count; i++) {
            int cp = in.read(Trits.STROKES);
            boolean surrogate = cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE;
            if (cp > Character.MAX_CODE_POINT || surrogate || cp <= previous) {
                throw SfiException.badContents("bad character list");
            }
            alphabet[i] = cp;
            previous = cp;
        }
        return alphabet;
    }
}
