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
                Vectors.hex(Hkdf.derive("HmacSHA256", ikm, new byte[0], 42)));
        // The same inputs with SHA-384 and SHA-512, values from OpenSSL's HKDF.
        assertEquals("c8c96e710f89b0d7990bca68bcdec8cf854062e54c73a7abc743fade9b242daacc1cea5670415b52849c",
                Vectors.hex(Hkdf.derive("HmacSHA384", ikm, new byte[0], 42)));
        assertEquals("f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac",
                Vectors.hex(Hkdf.derive("HmacSHA512", ikm, new byte[0], 42)));
    }

    @Test
    void hkdfRejectsBadLengths() {
        String[] hmacs = {"HmacSHA256", "HmacSHA384", "HmacSHA512"};
        int[] lens = {32, 48, 64};
        for (int i = 0; i < hmacs.length; i++) {
            String h = hmacs[i];
            int max = 255 * lens[i];
            assertThrows(IllegalArgumentException.class, () -> Hkdf.derive(h, new byte[32], new byte[0], 0));
            assertThrows(IllegalArgumentException.class, () -> Hkdf.derive(h, new byte[32], new byte[0], max + 1));
            assertEquals(max, Hkdf.derive(h, new byte[32], new byte[0], max).length);
        }
        for (String bad : new String[] {"HmacSHA1", "HmacMD5", "SHA-384", "", null}) {
            assertThrows(IllegalArgumentException.class, () -> Hkdf.derive(bad, new byte[32], new byte[0], 32));
        }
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
