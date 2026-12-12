package sfi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** HKDF against RFC 5869, the test JSON reader, and version pinning across builds. */
class SupportTest {
    @Test
    void hkdfRfc5869TestCase3() {
        // RFC 5869 A.3: SHA-256, zero-length salt and info.
        byte[] ikm = new byte[22];
        java.util.Arrays.fill(ikm, (byte) 0x0b);
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
                Vectors.hex(Hkdf.derive(ikm, new byte[0], 42)));
    }

    @Test
    void hkdfRejectsBadLengths() {
        assertThrows(IllegalArgumentException.class, () -> Hkdf.derive(new byte[32], new byte[0], 0));
        assertThrows(IllegalArgumentException.class, () -> Hkdf.derive(new byte[32], new byte[0], 255 * 32 + 1));
        assertEquals(255 * 32, Hkdf.derive(new byte[32], new byte[0], 255 * 32).length);
    }

    @Test
    void jsonReaderReadsWhatTheVectorsUse() {
        Object v = Json.parse(" {\"a\": [1, -2, 0], \"s\": \"caf\\u00e9 \\uD83D\\uDE00 \\\"q\\\" \\\\ \\n\","
                + " \"t\": true, \"f\": false, \"n\": null, \"o\": {}} ");
        assertEquals(Map.of("a", List.of(1L, -2L, 0L), "s", "caf\u00e9 \uD83D\uDE00 \"q\" \\ \n", "t", true,
                "f", false, "o", Map.of()), withoutNull(v));
    }

    @SuppressWarnings("unchecked")
    private static Object withoutNull(Object v) {
        Map<String, Object> m = new java.util.HashMap<>((Map<String, Object>) v);
        assertEquals(true, m.containsKey("n"));
        m.remove("n");
        return m;
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "{", "[1,]", "{\"a\":1,}", "{\"a\":1 \"b\":2}", "\"\\x\"", "\"\\u12\"", "01",
        "1.5", "1e3", "{\"a\":1,\"a\":2}", "[1] x", "tru", "\"a\nb\"", "99999999999999999999"})
    void jsonReaderRejectsMalformedInput(String text) {
        assertThrows(IllegalArgumentException.class, () -> Json.parse(text));
    }

    /** pom.xml must use the JUnit version pinned in gradle/libs.versions.toml (the one source of truth). */
    @Test
    void mavenAndGradleAgreeOnTheJunitVersion() throws IOException {
        Path root = Path.of(System.getProperty("user.dir"));
        String pom = Files.readString(root.resolve("pom.xml"), StandardCharsets.UTF_8);
        String toml = Files.readString(root.resolve("gradle/libs.versions.toml"), StandardCharsets.UTF_8);
        String fromToml = find(toml, "(?m)^junit\\s*=\\s*\"([^\"]+)\"");
        String fromPom = find(pom, "<junit\\.version>([^<]+)</junit\\.version>");
        assertEquals(fromToml, fromPom, "pom.xml <junit.version> vs gradle/libs.versions.toml junit");
    }

    private static String find(String text, String regex) {
        Matcher m = Pattern.compile(regex).matcher(text);
        if (!m.find()) throw new AssertionError("not found: " + regex);
        String v = m.group(1).trim();
        if (m.find()) throw new AssertionError("found twice: " + regex);
        return v;
    }
}
