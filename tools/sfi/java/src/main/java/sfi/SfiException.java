package sfi;

import java.util.Objects;

/**
 * Any problem with a key, a query or a sealed index file.
 *
 * <p>Every failure after the header (tag mismatch, bad packing, malformed
 * stream) carries the same message, {@link #DAMAGED}, as spec §5 asks (no
 * oracle). {@link #reason()} tells them apart for callers and tests; it is
 * only ever more specific than {@code TAG_MISMATCH} once the tag has been
 * verified, i.e. for files sealed with the right key.
 */
public final class SfiException extends Exception {
    private static final long serialVersionUID = 1L;

    /** The one message for every failure after the header. */
    public static final String DAMAGED = "wrong key or damaged index file";

    /** What went wrong. */
    public enum Reason {
        /** The key file is not 64 hex characters plus an optional line ending. */
        INVALID_KEY_FILE,
        /** A bad argument: key length, suite name, query or limit. */
        INVALID_ARGUMENT,
        /** The visible header is malformed (checked before the tag). */
        INVALID_HEADER,
        /** The HMAC tag does not match: wrong key or a changed file. */
        TAG_MISMATCH,
        /** A ciphertext byte is 243 or more, or a padding trit is not zero. */
        BAD_PACKING,
        /** The decrypted stream ends before the last word. */
        STREAM_ENDS_EARLY,
        /** The alphabet is not strictly ascending. */
        ALPHABET_NOT_SORTED,
        /** An alphabet code point is not on the language plane. */
        ALPHABET_OFF_PLANE,
        /** A word is longer than 24 characters. */
        WORD_TOO_LONG,
        /** A word uses an alphabet position beyond the alphabet. */
        POSITION_OUT_OF_RANGE,
        /** Trits remain after the last word. */
        TRAILING_TRITS,
        /** The same word appears twice. */
        DUPLICATE_WORD
    }

    private final Reason reason;

    SfiException(Reason reason, String message) {
        super(Objects.requireNonNull(message));
        this.reason = Objects.requireNonNull(reason);
    }

    static SfiException header(String detail) {
        return new SfiException(Reason.INVALID_HEADER, "not a sealed index: " + detail);
    }

    static SfiException damaged(Reason reason) {
        return new SfiException(reason, DAMAGED);
    }

    static SfiException argument(String message) {
        return new SfiException(Reason.INVALID_ARGUMENT, message);
    }

    public Reason reason() {
        return reason;
    }
}
