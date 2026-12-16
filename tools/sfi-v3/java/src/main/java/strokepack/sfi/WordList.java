package strokepack.sfi;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * The words of a list: UTF-8 text, one word per line or word&lt;TAB&gt;language.
 *
 * @param tooLong how many words were left out because they have over 24 characters
 */
public record WordList(List<Entry> entries, int tooLong) {
    /** Check a word list's size against this before reading it into memory. */
    public static final int MAX_BYTES = 512 * 1024 * 1024;

    public WordList {
        entries = List.copyOf(entries);
    }

    /**
     * Reads a word list. {@code language} is for lines that name none. Empty
     * lines are ignored. Any other bad line is refused with its number.
     */
    public static WordList parse(byte[] data, String language) throws SfiException {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException e) {
            throw SfiException.invalidArgument("word list is not valid UTF-8");
        }
        List<Entry> entries = new ArrayList<>();
        int tooLong = 0;
        int at = text.startsWith("﻿") ? 1 : 0;
        for (int number = 1; at < text.length(); number++) {
            int end = text.indexOf('\n', at);
            end = end < 0 ? text.length() : end;
            int next = end + 1;
            if (end > at && text.charAt(end - 1) == '\r') {
                end--;
            }
            String line = text.substring(at, end);
            at = next;
            if (line.isEmpty()) {
                continue;
            }
            String[] fields = line.split("\t", -1);
            if (fields[0].codePointCount(0, fields[0].length()) > PlaneTable.MAX_WORD_LENGTH) {
                tooLong++;
                continue;
            }
            Entry entry = new Entry(fields[0], fields.length > 1 ? fields[1] : language);
            try {
                if (fields.length > 2) {
                    throw SfiException.invalidArgument("too many tabs");
                }
                WordIndex.locate(entry.word().codePoints().toArray(), entry.language());
            } catch (SfiException e) {
                throw SfiException.invalidArgument("word list line " + number + ": " + e.getMessage());
            }
            entries.add(entry);
        }
        return new WordList(entries, tooLong);
    }
}
