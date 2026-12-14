package sfi;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** docs/sfi/vectors.json, typed. */
record Vectors(
        byte[] key,
        byte[] nonce,
        String macKey,
        String language,
        List<String> words,
        List<Integer> alphabet,
        List<Suite> suites,
        List<Query> queries,
        List<Plane> planes,
        List<KeyFileCase> keyFiles) {

    /** A shared key-file case: the file's bytes, and its key or null when refused. */
    record KeyFileCase(String name, byte[] file, String key) {
        @Override
        public String toString() {
            return name;
        }
    }

    record Suite(String name, int id, String hash, int tagBytes, String encKey, String macKey,
            String keystreamBytes, String keystream, byte[] file) {
        @Override
        public String toString() {
            return name;
        }
    }

    record Query(String query, List<Match> top) {}

    /** One index file of a non-Latin plane, sealed with one suite. */
    record PlaneFile(String suite, byte[] file) {
        @Override
        public String toString() {
            return suite;
        }
    }

    /** A small index on a non-Latin language plane. */
    record Plane(String language, List<String> words, List<Integer> alphabet, List<PlaneFile> files,
            List<Query> queries) {
        @Override
        public String toString() {
            return language;
        }
    }

    private static final HexFormat HEX = HexFormat.of();
    private static Vectors loaded;

    static synchronized Vectors get() {
        if (loaded == null) {
            loaded = load(locate());
        }
        return loaded;
    }

    /** -Dsfi.vectors=..., else docs/sfi/vectors.json three levels above the project. */
    static Path locate() {
        String prop = System.getProperty("sfi.vectors");
        if (prop != null && !prop.isBlank()) {
            return Path.of(prop);
        }
        return Path.of(System.getProperty("user.dir"), "..", "..", "..", "docs", "sfi", "vectors.json").normalize();
    }

    static byte[] hex(String s) {
        return HEX.parseHex(s);
    }

    static String hex(byte[] b) {
        return HEX.formatHex(b);
    }

    @SuppressWarnings("unchecked")
    private static Vectors load(Path path) {
        String text;
        try {
            text = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + path, e);
        }
        Map<String, Object> v = (Map<String, Object>) Json.parse(text);
        List<Suite> suites = ((List<Object>) v.get("suites")).stream().map(o -> {
            Map<String, Object> s = (Map<String, Object>) o;
            return new Suite((String) s.get("name"), ((Long) s.get("id")).intValue(), (String) s.get("hash"),
                    ((Long) s.get("tagBytes")).intValue(), (String) s.get("encKey"), (String) s.get("macKey"),
                    (String) s.get("keystreamBytes"), (String) s.get("keystream"), hex((String) s.get("file")));
        }).toList();
        List<Query> queries = queries(v.get("queries"));
        List<Plane> planes = ((List<Object>) v.get("planes")).stream().map(o -> {
            Map<String, Object> p = (Map<String, Object>) o;
            List<PlaneFile> files = ((List<Object>) p.get("files")).stream().map(f -> {
                Map<String, Object> pf = (Map<String, Object>) f;
                return new PlaneFile((String) pf.get("suite"), hex((String) pf.get("file")));
            }).toList();
            return new Plane((String) p.get("language"), strings(p.get("words")), ints(p.get("alphabet")), files,
                    queries(p.get("queries")));
        }).toList();
        return new Vectors(
                hex((String) v.get("key")),
                hex((String) v.get("nonce")),
                (String) v.get("macKey"),
                (String) v.get("language"),
                strings(v.get("words")),
                ints(v.get("alphabet")),
                suites,
                queries,
                planes,
                ((List<Object>) v.get("keyFiles")).stream().map(o -> {
                    Map<String, Object> k = (Map<String, Object>) o;
                    return new KeyFileCase((String) k.get("name"), hex((String) k.get("file")),
                            (String) k.get("key"));
                }).toList());
    }

    @SuppressWarnings("unchecked")
    private static List<String> strings(Object list) {
        return ((List<Object>) list).stream().map(w -> (String) w).toList();
    }

    @SuppressWarnings("unchecked")
    private static List<Integer> ints(Object list) {
        return ((List<Object>) list).stream().map(n -> ((Long) n).intValue()).toList();
    }

    @SuppressWarnings("unchecked")
    private static List<Query> queries(Object list) {
        return ((List<Object>) list).stream().map(o -> {
            Map<String, Object> q = (Map<String, Object>) o;
            List<Match> top = ((List<Object>) q.get("top")).stream().map(t -> {
                Map<String, Object> m = (Map<String, Object>) t;
                return new Match((String) m.get("word"), ((Long) m.get("m")).intValue(),
                        ((Long) m.get("a")).intValue());
            }).toList();
            return new Query((String) q.get("query"), top);
        }).toList();
    }

    static List<Suite> allSuites() {
        return get().suites();
    }

    static byte[] file(String suiteName) {
        return get().suites().stream().filter(s -> s.name().equals(suiteName)).findFirst().orElseThrow().file()
                .clone();
    }
}
