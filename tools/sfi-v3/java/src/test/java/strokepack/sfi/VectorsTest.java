package strokepack.sfi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The vectors in the repository's tests/, which every reader must match. */
class VectorsTest {
    static Map<?, ?> load(String name) throws IOException {
        Path path = Path.of("..", "..", "..", "tests", name);
        return (Map<?, ?>) Json.parse(Files.readString(path));
    }

    static byte[] hex(Object value) {
        return HexFormat.of().parseHex((String) value);
    }

    static List<?> list(Object value) {
        return (List<?>) value;
    }

    private static int number(Object value) {
        return Math.toIntExact((Long) value);
    }

    private static Entry entry(Object value) {
        return new Entry((String) list(value).get(0), (String) list(value).get(1));
    }

    static List<Entry> entries(WordIndex index) {
        List<Entry> out = new ArrayList<>();
        for (int i = 0; i < index.size(); i++) {
            out.add(index.entry(i));
        }
        return out;
    }

    @Test
    void filesOpenToTheWordsTheyWereMadeFrom() throws Exception {
        Map<?, ?> v = load("index-vectors.json");
        assertEquals(4, list(v.get("files")).size());
        for (Object item : list(v.get("files"))) {
            Map<?, ?> f = (Map<?, ?>) item;
            byte[] file = hex(f.get("hex"));
            List<Entry> want = list(f.get("entries")).stream().map(VectorsTest::entry).toList();
            assertEquals(want, entries(SealedIndex.open(file, hex(v.get("key")))));
            SealedInfo info = SealedIndex.info(file);
            assertEquals(number(f.get("suite")), info.suite().id());
            assertEquals(want.size(), info.words());
        }
    }

    @Test
    void planes() throws Exception {
        for (Object item : list(load("search-vectors.json").get("entries"))) {
            Entry e = entry(item);
            String[] planes = WordIndex.locate(e.word().codePoints().toArray(), e.language());
            assertEquals(list(item).get(2), String.join(" ", planes), e.word());
        }
    }

    @Test
    void rankingsAtEveryLimit() throws Exception {
        Map<?, ?> v = load("search-vectors.json");
        WordIndex index = SealedIndex.open(hex(v.get("hex")), hex(v.get("key")));
        assertTrue(list(v.get("queries")).size() >= 20);
        for (Object item : list(v.get("queries"))) {
            Map<?, ?> q = (Map<?, ?>) item;
            String word = (String) q.get("word");
            List<Match> want = new ArrayList<>();
            for (Object row : list(q.get("ranking"))) {
                Entry e = index.entry(number(list(row).get(0)));
                int equal = number(list(row).get(1));
                int near = number(list(row).get(2));
                want.add(new Match(e.word(), e.language(), equal, near, 0));
            }
            assertEquals(index.size(), want.size());
            for (int limit = 1; limit <= want.size() + 1; limit++) {
                List<Match> got = index.search(word, (String) q.get("language"), limit);
                assertEquals(want.subList(0, Math.min(limit, want.size())), got.stream()
                        .map(m -> new Match(m.word(), m.language(), m.equal(), m.near(), 0)).toList());
                for (Match m : got) {
                    double lengths = (double) word.codePointCount(0, word.length())
                            * m.word().codePointCount(0, m.word().length());
                    double cosine = (m.equal() + m.near() / Math.sqrt(2)) / 13 / Math.sqrt(lengths);
                    assertEquals(cosine, m.cosine(), 1e-12);
                }
            }
        }
    }
}
