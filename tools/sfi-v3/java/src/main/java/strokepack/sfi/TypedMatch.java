package strokepack.sfi;

/**
 * One result of {@link WordIndex#searchTyped}.
 *
 * @param mistakes letters missing, extra or wrong, and neighbours swapped
 */
public record TypedMatch(String word, String language, int mistakes) {}
