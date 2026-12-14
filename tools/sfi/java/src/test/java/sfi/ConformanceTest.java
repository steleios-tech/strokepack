package sfi;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** docs/sfi/vectors.json, for every cipher suite. */
class ConformanceTest {
    static Stream<Vectors.Suite> suites() {
        return Vectors.allSuites().stream();
    }

    static Stream<Arguments> suitesAndQueries() {
        return Vectors.allSuites().stream().flatMap(s ->
                Vectors.get().queries().stream().map(q -> Arguments.of(s, q.query(), q.top())));
    }

    static Stream<Arguments> planeFiles() {
        return Vectors.get().planes().stream().flatMap(p -> p.files().stream().map(f -> Arguments.of(p, f)));
    }

    @Test
    void otherScriptPlanesArePublished() {
        assertEquals(List.of("ka", "my", "fa", "bo"),
                Vectors.get().planes().stream().map(Vectors.Plane::language).toList());
    }

    /** Georgian, Burmese, Persian and Tibetan indexes, for every suite. */
    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("planeFiles")
    void otherScriptPlaneOpensAndRanks(Vectors.Plane p, Vectors.PlaneFile f) throws SfiException {
        OpenedIndex opened = SealedIndex.open(f.file(), Vectors.get().key());
        assertEquals(p.language(), opened.language());
        assertEquals(f.suite(), opened.suite().suiteName());
        assertEquals(p.words(), opened.index().words());
        assertArrayEquals(p.alphabet().stream().mapToInt(Integer::intValue).toArray(), opened.index().alphabet());
        for (Vectors.Query q : p.queries()) {
            assertEquals(q.top(), opened.index().nearest(q.query(), p.words().size()), q.query());
        }
    }

    @Test
    void everySuiteIsPublishedAndKnown() {
        assertEquals(List.of("aes-256-ctr", "chacha20", "aes-256-ctr-sha384", "aes-256-ctr-sha512"),
                Vectors.allSuites().stream().map(Vectors.Suite::name).toList());
        for (Vectors.Suite s : Vectors.allSuites()) {
            CipherSuite known = CipherSuite.byId(s.id()).orElseThrow();
            assertEquals(s.name(), known.suiteName());
            assertEquals(s.tagBytes(), known.tagBytes());
            assertEquals("Hmac" + s.hash().toUpperCase(java.util.Locale.ROOT), known.hmac());
        }
        assertEquals(CipherSuite.values().length, Vectors.allSuites().size());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void subKeys(Vectors.Suite s) throws SfiException {
        SurfaceCipher c = new SurfaceCipher(Vectors.get().key(), CipherSuite.byName(s.name()));
        assertEquals(s.encKey(), Vectors.hex(c.encKey()));
        assertEquals(s.macKey(), Vectors.hex(c.macKey()));
        assertEquals(s.tagBytes(), c.macKey().length);
    }

    @Test
    void sha256SuitesShareTheTopLevelMacKey() {
        for (Vectors.Suite s : Vectors.allSuites()) {
            assertEquals(s.hash().equals("sha256"), s.macKey().equals(Vectors.get().macKey()), s.name());
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void rawKeystreamBytes(Vectors.Suite s) throws SfiException {
        Keystream ks = new SurfaceCipher(Vectors.get().key(), CipherSuite.byName(s.name()))
                .keystream(Vectors.get().nonce());
        byte[] got = new byte[32];
        for (int i = 0; i < got.length; i++) got[i] = (byte) ks.nextByte();
        assertEquals(s.keystreamBytes(), Vectors.hex(got));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void keystreamTrits(Vectors.Suite s) throws SfiException {
        Keystream ks = new SurfaceCipher(Vectors.get().key(), CipherSuite.byName(s.name()))
                .keystream(Vectors.get().nonce());
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 40; i++) sb.append(ks.nextTrit());
        assertEquals(s.keystream(), sb.toString());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void opensToWordsAlphabetAndLanguage(Vectors.Suite s) throws SfiException {
        OpenedIndex opened = SealedIndex.open(s.file(), Vectors.get().key());
        assertEquals(Vectors.get().language(), opened.language());
        assertEquals(s.name(), opened.suite().suiteName());
        assertEquals(Vectors.get().words(), opened.index().words());
        assertArrayEquals(Vectors.get().alphabet().stream().mapToInt(Integer::intValue).toArray(),
                opened.index().alphabet());
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("suitesAndQueries")
    void fullRankingMatches(Vectors.Suite s, String query, List<Match> top) throws SfiException {
        FlatIndex index = SealedIndex.open(s.file(), Vectors.get().key()).index();
        assertEquals(top, index.nearest(query, Vectors.get().words().size()));
        assertEquals(top, index.nearest(query, FlatIndex.MAX_RESULTS)); // limit above size
        assertEquals(top.subList(0, 3), index.nearest(query, 3)); // the heap keeps the best
        assertEquals(top.subList(0, 1), index.nearest(query, 1));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void testSealerReproducesTheVectorFile(Vectors.Suite s) throws SfiException {
        int[] alphabet = Vectors.get().alphabet().stream().mapToInt(Integer::intValue).toArray();
        List<int[]> words = Vectors.get().words().stream().map(w -> TestSealer.positions(alphabet, w)).toList();
        byte[] plain = TestSealer.stream(alphabet, words).toTrits();
        byte[] sealed = TestSealer.seal(CipherSuite.byName(s.name()), Vectors.get().key(), Vectors.get().language(),
                words.size(), plain, Vectors.get().nonce());
        assertEquals(Vectors.hex(s.file()), Vectors.hex(sealed));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void everySingleByteFlipIsRefused(Vectors.Suite s) {
        byte[] file = s.file();
        List<Integer> accepted = new ArrayList<>();
        for (int i = 0; i < file.length; i++) {
            for (int bit = 0; bit < 8; bit++) {
                byte[] bad = file.clone();
                bad[i] ^= (byte) (1 << bit);
                try {
                    SealedIndex.open(bad, Vectors.get().key());
                    accepted.add(i * 8 + bit);
                } catch (SfiException e) {
                    assertTrue(e.reason() == SfiException.Reason.INVALID_HEADER
                            || e.reason() == SfiException.Reason.TAG_MISMATCH, e.reason() + " at byte " + i);
                    if (e.reason() == SfiException.Reason.TAG_MISMATCH) {
                        assertEquals(SfiException.DAMAGED, e.getMessage());
                    }
                }
            }
        }
        assertEquals(List.of(), accepted, "accepted bit flips (byte*8+bit)");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void wrongKeyIsRefusedWithTheOneMessage(Vectors.Suite s) {
        for (byte[] key : List.of(new byte[32], flipLastBit(Vectors.get().key()))) {
            SfiException e = assertThrows(SfiException.class, () -> SealedIndex.open(s.file(), key));
            assertEquals(SfiException.DAMAGED, e.getMessage());
            assertEquals(SfiException.Reason.TAG_MISMATCH, e.reason());
        }
    }

    /** Same tag length: the tag fails. Another tag length: the length check fails. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void relabellingTheSuiteIsRefused(Vectors.Suite s) {
        for (CipherSuite other : CipherSuite.values()) {
            if (other.id() == s.id()) {
                continue;
            }
            byte[] file = s.file().clone();
            file[4] = (byte) other.id();
            SfiException e = assertThrows(SfiException.class, () -> SealedIndex.open(file, Vectors.get().key()));
            if (other.tagBytes() == s.tagBytes()) {
                assertEquals(SfiException.Reason.TAG_MISMATCH, e.reason(), other.suiteName());
            } else {
                assertEquals("not a sealed index: length does not match the header", e.getMessage(),
                        other.suiteName());
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void tagLengthIsTheSuites(Vectors.Suite s) {
        byte[] f = s.file();
        for (byte[] bad : List.of(java.util.Arrays.copyOf(f, f.length - 1),
                java.util.Arrays.copyOf(f, f.length - s.tagBytes()), java.util.Arrays.copyOf(f, f.length + 1))) {
            SfiException e = assertThrows(SfiException.class, () -> SealedIndex.open(bad, Vectors.get().key()));
            assertEquals(SfiException.Reason.INVALID_HEADER, e.reason(), s.name() + " " + bad.length);
        }
    }

    @Test
    void tagOfAnotherHashIsRefused() throws Exception {
        // An HMAC-SHA512 tag cut to 48 bytes must not pass as HMAC-SHA384.
        Vectors.Suite s = Vectors.allSuites().stream()
                .filter(x -> x.name().equals("aes-256-ctr-sha384")).findFirst().orElseThrow();
        byte[] f = s.file().clone();
        int body = f.length - 48;
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA512");
        mac.init(new javax.crypto.spec.SecretKeySpec(java.util.HexFormat.of().parseHex(s.macKey()), "HmacSHA512"));
        mac.update(f, 0, body);
        System.arraycopy(mac.doFinal(), 0, f, body, 48);
        SfiException e = assertThrows(SfiException.class, () -> SealedIndex.open(f, Vectors.get().key()));
        assertEquals(SfiException.Reason.TAG_MISMATCH, e.reason());
    }

    private static byte[] flipLastBit(byte[] key) {
        byte[] k = key.clone();
        k[31] ^= 1;
        return k;
    }

    static Stream<Vectors.KeyFileCase> keyFiles() {
        return Vectors.get().keyFiles().stream();
    }

    /** Every reader runs these: ASCII hex in either case decodes; nothing else does. */
    @ParameterizedTest(name = "sharedKeyFileCase: {0}")
    @MethodSource("keyFiles")
    void sharedKeyFileCase(Vectors.KeyFileCase c) throws SfiException {
        if (c.key() == null) {
            SfiException e = assertThrows(SfiException.class, () -> KeyFile.parse(c.file()), c.name());
            assertEquals(SfiException.Reason.INVALID_KEY_FILE, e.reason(), c.name());
        } else {
            assertEquals(c.key(), Vectors.hex(KeyFile.parse(c.file())), c.name());
        }
    }

    @Test
    void sharedKeyFileCasesArePresent() {
        assertTrue(Vectors.get().keyFiles().size() >= 30);
    }
}
