package strokepack.sfi;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainTest {
    @TempDir
    Path dir;

    private String secret;
    private String file;
    private String key;

    @BeforeEach
    void write() throws IOException {
        secret = (String) VectorsTest.load("search-vectors.json").get("key");
        file = save("a.sfi", VectorsTest.hex(VectorsTest.load("search-vectors.json").get("hex")));
        key = save("a.key", utf8(secret));
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private String save(String name, byte[] data) throws IOException {
        return Files.write(dir.resolve(name), data).toString();
    }

    private void check(int code, String want, String keyPath, boolean unicode, byte[] input, String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        Main main = new Main(keyPath, unicode, new ByteArrayInputStream(input),
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(code, main.run(args), String.join(" ", args));
        String errors = err.toString(StandardCharsets.UTF_8);
        String text = code == 0 ? out.toString(StandardCharsets.UTF_8) : errors;
        assertTrue(text.contains(want), text);
        assertFalse(errors.contains(secret.substring(1)));
    }

    private void check(int code, String want, String keyPath, String... args) {
        check(code, want, keyPath, true, new byte[0], args);
    }

    @Test
    void results() {
        check(0, "1.0000\t和\ten\n", key, "search", file, "和", "en", "1");
        check(0, "1.0000\tchat\ten\n", key, "search", file, "chat");
        check(0, "\"suite\":\"aes-256-ctr-sha384\"", null, "info", file);
    }

    @Test
    void errors() throws IOException {
        check(1, "INDEX_KEY_FILE", null, "search", file, "a");
        check(1, "INDEX_KEY_FILE", "", "search", file, "a");
        check(1, "64 hex", save("short", utf8(secret.substring(1))), "search", file, "a");
        check(1, "too large", save("big", new byte[129]), "search", file, "a");
        check(1, "cannot read", key + ".none", "search", file, "a");
        check(1, "cannot read", key, "search", dir.toString(), "a");
        check(1, "cannot read", key, "search", "\0", "a");
        check(1, "limit", key, "search", file, "a", "en", "x");
        check(1, "limit", key, "search", file, "a", "en", "0");
        check(1, "unsupported character", key, "search", file, "a b");
        check(1, "not a sealed index", null, "info", key);
        check(2, "usage", key);
        check(2, "usage", key, "info");
        check(2, "usage", key, "search", file, "a", "en", "1", "more");
        check(1, "INDEX_KEY_FILE", null, "typed", file, "a");
        check(1, "limit", key, "typed", file, "a", "en", "0");
        check(1, "unsupported character", key, "typed", file, "a b");
        check(2, "usage", key, "typed", file);
        check(2, "usage", key, "typed", file, "a", "en", "1", "more");
    }

    @Test
    void builds() throws IOException {
        String words = save("words.txt", utf8("chat\tfr\nchat\r\nchar\n\nशांति\n🚀\n"));
        String built = dir.resolve("b.sfi").toString();
        String found = "1.0000\tchat\tfr\n1.0000\tchat\ten\n0.9808\tchar\ten\n";
        check(0, "{\"suite\":\"aes-256-ctr-sha384\",\"words\":5,", key, "build", built, words);
        check(0, found, key, "search", built, "chat", "fr", "3");
        check(0, "1\tchat\tfr\n1\tchat\ten\n2\tchar\ten\n", key, "typed", built, "chta", "fr", "3");
        check(0, "{\"suite\":\"aes-256-ctr-sha512\",\"words\":5,", key, "build", built, words, "--sha512");
        check(0, found, key, "search", built, "chat", "fr", "3");
        String longWords = save("long.txt", utf8("a".repeat(24) + "\n" + "a".repeat(25) + "\n"));
        check(0, "\"words\":1,", key, "build", dir.resolve("long.sfi").toString(), longWords, "fr");

        // A failed build keeps the old file and leaves nothing behind.
        byte[] before = Files.readAllBytes(Path.of(built));
        Files.createDirectories(dir.resolve("folder.sfi").resolve("inside"));
        check(1, "word list line 3: ", key, "build", built, save("bad", utf8("fine\n\nnot fine\n")));
        check(1, "at least one word", key, "build", built, save("empty", utf8("\n")));
        check(1, "cannot read", key, "build", built, key + ".none");
        check(1, "end in .sfi", key, "build", words, words);
        check(1, "unknown language", key, "build", built, words, "xx");
        check(1, "INDEX_KEY_FILE", null, "build", built, words);
        check(1, "cannot write", key, "build", dir.resolve("folder.sfi").toString(), words);
        check(1, "cannot write", key, "build", dir.resolve("none").resolve("a.sfi").toString(), words);
        check(2, "usage", key, "build", built);
        check(2, "usage", key, "build", built, "--sha512");
        assertArrayEquals(before, Files.readAllBytes(Path.of(built)));
        try (Stream<Path> files = Files.list(dir)) {
            assertEquals(List.of(), files.filter(f -> f.toString().contains(".tmp-")).toList());
        }
    }

    @Test
    void wordsTheSystemMayHaveChanged() {
        check(1, "standard input", key, false, new byte[0], "search", file, "?");
        check(1, "standard input", key, false, new byte[0], "search", file, "a�");
        check(0, "1.0000\tchat", key, false, new byte[0], "search", file, "chat");
        check(0, "1.0000\t和\ten\n", key, false, utf8("和\r\n"), "search", file, "-", "en", "1");
        check(1, "UTF-8", key, false, new byte[] {'a', (byte) 0xFF}, "search", file, "-");
        check(0, "0\t和\ten\n", key, false, utf8("和\n"), "typed", file, "-", "en", "1");
        check(1, "standard input", key, false, new byte[0], "typed", file, "?");
        check(1, "1-24", key, false, new byte[99], "search", file, "-");
        check(1, "1-24", key, false, new byte[0], "search", file, "-");
    }
}
