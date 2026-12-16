package strokepack.sfi;

/** Every refusal. The message never holds key material. */
public final class SfiException extends Exception {
    private static final long serialVersionUID = 1L;

    /** The class of a refusal. */
    public enum Problem {
        /** The key file is not 64 hex characters and at most one line ending. */
        KEY_FILE,
        /** The header, which is visible without the key, is wrong. */
        NOT_SEALED_INDEX,
        /** The tag does not match. A wrong key looks the same as damage. */
        WRONG_KEY_OR_DAMAGED,
        /** A faulty writer: the tag is right but the contents are not. */
        BAD_CONTENTS,
        /** A bad key size, query, language or limit. */
        INVALID_ARGUMENT
    }

    private final Problem problem;

    private SfiException(Problem problem, String message) {
        super(message);
        this.problem = problem;
    }

    public Problem problem() {
        return problem;
    }

    static SfiException keyFile() {
        return new SfiException(Problem.KEY_FILE, "key file must hold 64 hex characters");
    }

    static SfiException notSealedIndex(String reason) {
        return new SfiException(Problem.NOT_SEALED_INDEX, "not a sealed index: " + reason);
    }

    static SfiException wrongKeyOrDamaged() {
        return new SfiException(Problem.WRONG_KEY_OR_DAMAGED, "wrong key or damaged index file");
    }

    static SfiException badContents(String reason) {
        return new SfiException(Problem.BAD_CONTENTS, "index file: " + reason);
    }

    static SfiException invalidArgument(String reason) {
        return new SfiException(Problem.INVALID_ARGUMENT, reason);
    }
}
