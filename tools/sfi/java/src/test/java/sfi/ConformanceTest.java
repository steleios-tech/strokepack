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
    void bothSuitesArePublishedAndKnown() {
        assertEquals(List.of("aes-256-ctr", "chacha20"),
                Vectors.allSuites().stream().map(Vectors.Suite::name).toList());
        for (Vectors.Suite s : Vectors.allSuites()) {
            CipherSuite known = CipherSuite.byId(s.id()).orElseThrow();
            assertEquals(s.name(), known.suiteName());
        }
        assertEquals(CipherSuite.values().length, Vectors.allSuites().size());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("suites")
    void subKeys(Vectors.Suite s) throws SfiException {
        SurfaceCipher c = new SurfaceCipher(Vectors.get().key(), CipherSuite.byName(s.name()));
        assertEquals(s.encKey(), Vectors.hex(c.encKey()));
        assertEquals(Vectors.get().macKey(), Vectors.hex(c.macKey()));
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

    @Test
    void relabellingTheSuiteBreaksTheTag() {
        byte[] file = Vectors.file("chacha20");
        file[4] = 1;
        SfiException e = assertThrows(SfiException.class, () -> SealedIndex.open(file, Vectors.get().key()));
        assertEquals(SfiException.Reason.TAG_MISMATCH, e.reason());
    }

    private static byte[] flipLastBit(byte[] key) {
        byte[] k = key.clone();
        k[31] ^= 1;
        return k;
    }
}
