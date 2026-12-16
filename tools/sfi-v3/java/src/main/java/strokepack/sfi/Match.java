package strokepack.sfi;

/**
 * One search result.
 *
 * @param equal strokes that are equal
 * @param near strokes that are 45 degrees apart
 * @param cosine 1 for the same letters in any language; for display only
 */
public record Match(String word, String language, int equal, int near, double cosine) {}
