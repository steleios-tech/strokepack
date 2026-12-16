package strokepack.sfi;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

/**
 * Which plane each character is on, from the shared table planes.txt. The
 * Character class is not used: its Unicode version depends on the Java
 * version, and then two readers could disagree.
 */
final class PlaneTable {
    static final int MAX_WORD_LENGTH = 24;
    private static final Set<String> RULES = Set.of("*latin", "*han", "*arabic", "*cyrillic");
    private static final Set<String> MARKS = Set.of("-", "ja", "ur", "fa", "uk");

    /**
     * @param plane a plane's code, or a rule such as "*latin"
     * @param mark what the character decides about the shared scripts in its word, or "-"
     */
    record CharInfo(String plane, String mark) {}

    private final Set<String> languages;
    /** Ascending, without overlaps. */
    private final int[] first;
    private final int[] last;
    private final CharInfo[] infos;

    PlaneTable(String text) {
        List<String> lines = text.lines().filter(line -> !line.startsWith("#")).toList();
        if (lines.size() < 2 || !lines.get(0).startsWith("languages ")) {
            throw broken();
        }
        languages = Set.of(lines.get(0).substring("languages ".length()).split(" ", -1));
        int count = lines.size() - 1;
        first = new int[count];
        last = new int[count];
        infos = new CharInfo[count];
        int previous = -1;
        for (int i = 0; i < count; i++) {
            String[] f = lines.get(i + 1).split(" ", -1);
            if (f.length != 4 || f[2].isEmpty() || !MARKS.contains(f[3])
                    || (f[2].charAt(0) == '*' && !RULES.contains(f[2]))) {
                throw broken();
            }
            first[i] = Integer.parseInt(f[0], 16); // a NumberFormatException is an IllegalArgumentException
            last[i] = Integer.parseInt(f[1], 16);
            if (first[i] <= previous || last[i] < first[i]) {
                throw broken();
            }
            infos[i] = new CharInfo(f[2], f[3]);
            previous = last[i];
        }
    }

    private static IllegalArgumentException broken() {
        return new IllegalArgumentException("broken plane table");
    }

    /** Loaded on first use, once, by any thread. */
    private static final class Shared {
        static final PlaneTable TABLE = load();

        private static PlaneTable load() {
            try (InputStream in = PlaneTable.class.getResourceAsStream("planes.txt")) {
                if (in == null) {
                    throw new IllegalStateException("planes.txt is missing from the jar");
                }
                return new PlaneTable(new String(in.readAllBytes(), StandardCharsets.US_ASCII));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }

    static PlaneTable shared() {
        return Shared.TABLE;
    }

    /** Null for a character that no word may hold. */
    CharInfo info(int codePoint) {
        int low = 0;
        int high = first.length - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            if (codePoint < first[middle]) {
                high = middle - 1;
            } else if (codePoint > last[middle]) {
                low = middle + 1;
            } else {
                return infos[middle];
            }
        }
        return null;
    }

    boolean hasLanguage(String code) {
        return languages.contains(code);
    }

    /** The plane of each character, or an empty array if no word may hold one of them. */
    String[] planes(int[] word, String language) {
        CharInfo[] found = new CharInfo[word.length];
        for (int i = 0; i < word.length; i++) {
            found[i] = info(word[i]);
            if (found[i] == null) {
                return new String[0];
            }
        }
        return planes(found, language);
    }

    /** The plane of each character of one word. */
    static String[] planes(CharInfo[] found, String language) {
        String han = "zh";
        String arabic = "ar";
        String cyrillic = "ru";
        for (CharInfo info : found) {
            switch (info.mark()) {
                case "ja" -> han = "ja";
                case "ur" -> arabic = "ur";
                case "fa" -> arabic = arabic.equals("ur") ? "ur" : "fa";
                case "uk" -> cyrillic = "uk";
                default -> { }
            }
        }
        String[] planes = new String[found.length];
        for (int i = 0; i < found.length; i++) {
            planes[i] = switch (found[i].plane()) {
                case "*latin" -> language;
                case "*han" -> han;
                case "*arabic" -> arabic;
                case "*cyrillic" -> cyrillic;
                default -> found[i].plane();
            };
        }
        return planes;
    }
}
