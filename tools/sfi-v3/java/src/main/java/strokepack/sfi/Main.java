package strokepack.sfi;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Locale;

/** The command line. */
public final class Main {
    private static final String USAGE = """
            usage (INDEX_KEY_FILE names the key file):
              java -jar sfi.jar build <out.sfi> <words.txt> [language] [--sha512]
                                             one word per line, or word<TAB>language
              java -jar sfi.jar search <in.sfi> <word> [language] [limit]
              java -jar sfi.jar typed <in.sfi> <word> [language] [limit]
                                             finds mistyped words
              java -jar sfi.jar info <in.sfi>                  needs no key
            With - as the word, it is read from standard input as UTF-8.
            """;
    /** 24 characters of 4 bytes and a line ending. */
    private static final int MAX_INPUT_BYTES = 98;

    private final String keyPath;
    private final boolean argumentsAreUnicode;
    private final InputStream in;
    private final PrintStream out;
    private final PrintStream err;

    Main(String keyPath, boolean argumentsAreUnicode, InputStream in, PrintStream out, PrintStream err) {
        this.keyPath = keyPath;
        this.argumentsAreUnicode = argumentsAreUnicode;
        this.in = in;
        this.out = out;
        this.err = err;
    }

    public static void main(String[] args) {
        PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), false, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8);
        boolean unicode = "UTF-8".equalsIgnoreCase(System.getProperty("sun.jnu.encoding"));
        int code = new Main(System.getenv("INDEX_KEY_FILE"), unicode, System.in, out, err).run(args);
        out.flush();
        System.exit(code);
    }

    /** Returns the exit code: 1 for an error, 2 for wrong usage. */
    int run(String... args) {
        String mode = args.length == 0 ? "" : args[0];
        boolean strong = mode.equals("build") && args[args.length - 1].equals("--sha512");
        String[] names = strong ? Arrays.copyOf(args, args.length - 1) : args;
        try {
            if (mode.equals("build") && (names.length == 3 || names.length == 4)) {
                build(names[1], names[2], names.length > 3 ? names[3] : "en", strong ? Suite.SHA512 : Suite.SHA384);
            } else if ((mode.equals("search") || mode.equals("typed")) && args.length >= 3 && args.length <= 5) {
                search(mode.equals("typed"), args[1], args[2], args.length > 3 ? args[3] : "en", args.length > 4 ? args[4] : "10");
            } else if (mode.equals("info") && args.length == 2) {
                info(args[1]);
            } else {
                err.print(USAGE);
                return 2;
            }
        } catch (SfiException e) {
            err.println("error: " + e.getMessage());
            return 1;
        } catch (IOException | InvalidPathException e) {
            err.println("error: cannot read the file");
            return 1;
        }
        return 0;
    }

    private byte[] readKey() throws SfiException, IOException {
        if (keyPath == null || keyPath.isEmpty()) {
            throw SfiException.invalidArgument("set INDEX_KEY_FILE to the key file");
        }
        return KeyFile.parse(read(keyPath, KeyFile.MAX_BYTES));
    }

    private void build(String path, String list, String language, Suite suite) throws SfiException, IOException {
        // The cheap checks first: a wrong setup should fail before the slow work.
        if (!path.endsWith(".sfi")) {
            throw SfiException.invalidArgument("index files must end in .sfi");
        }
        byte[] key = readKey();
        WordList words = WordList.parse(read(list, WordList.MAX_BYTES), language);
        byte[] file = SealedIndex.seal(WordIndex.build(words.entries()), key, suite);
        replace(Path.of(path), file);
        if (words.tooLong() > 0) {
            err.print("warning: left out " + words.tooLong() + " words of over 24 characters\n");
        }
        printInfo(file);
    }

    /**
     * Writes a new file beside the target, flushes it to disk and moves it into
     * place, so a crash leaves the old file or the new one, never half.
     */
    private static void replace(Path path, byte[] data) throws SfiException {
        Path temporary = null;
        try {
            Path folder = path.toAbsolutePath().getParent();
            // On systems with POSIX permissions, only its owner can read it.
            temporary = Files.createTempFile(folder, path.getFileName() + ".tmp-", "");
            try (FileChannel file = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                ByteBuffer rest = ByteBuffer.wrap(data);
                while (rest.hasRemaining()) {
                    file.write(rest);
                }
                file.force(true);
            }
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException also) {
                    e.addSuppressed(also);
                }
            }
            throw SfiException.invalidArgument("cannot write the file");
        }
    }

    private void search(boolean typed, String path, String word, String language, String limit)
            throws SfiException, IOException {
        if (!limit.matches("[0-9]{1,4}")) {
            throw SfiException.invalidArgument("limit must be 1-1000");
        }
        byte[] key = readKey();
        String query = word.equals("-") ? readWord() : checkArgument(word);
        WordIndex index = SealedIndex.open(read(path, SealedIndex.MAX_FILE_BYTES), key);
        if (typed) {
            for (TypedMatch m : index.searchTyped(query, language, Integer.parseInt(limit))) {
                printLine("%d\t%s\t%s", m.mistakes(), m.word(), m.language());
            }
            return;
        }
        for (Match m : index.search(query, language, Integer.parseInt(limit))) {
            printLine("%.4f\t%s\t%s", m.cosine(), m.word(), m.language());
        }
    }

    /**
     * On Windows, Java gets its arguments in an old code page, which turns
     * most other characters into "?". Searching for that would be wrong.
     */
    private String checkArgument(String word) throws SfiException {
        if (!argumentsAreUnicode && (word.contains("?") || word.contains("�"))) {
            throw SfiException.invalidArgument(
                    "this system may have changed the word: give - and the word on standard input");
        }
        return word;
    }

    private String readWord() throws SfiException, IOException {
        byte[] data = in.readNBytes(MAX_INPUT_BYTES + 1);
        if (data.length > MAX_INPUT_BYTES) {
            throw SfiException.invalidArgument("word must be 1-24 characters long");
        }
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
            return text.replaceFirst("\\r?\\n\\z", "");
        } catch (CharacterCodingException e) {
            throw SfiException.invalidArgument("word is not valid UTF-8");
        }
    }

    private void info(String path) throws SfiException, IOException {
        printInfo(read(path, SealedIndex.MAX_FILE_BYTES));
    }

    private void printInfo(byte[] file) throws SfiException {
        SealedInfo info = SealedIndex.info(file);
        printLine("{\"suite\":\"%s\",\"words\":%d,\"trits\":%d,\"bytes\":%d}",
                info.suite().label(), info.words(), info.trits(), file.length);
    }

    /** Ends lines with "\n" on every system, so that the output is always the same. */
    private void printLine(String format, Object... values) {
        out.print(String.format(Locale.ROOT, format, values) + "\n");
    }

    /** Stops at {@code limit} bytes, so a huge file cannot fill the memory. */
    private static byte[] read(String path, int limit) throws SfiException, IOException {
        try (InputStream file = Files.newInputStream(Path.of(path))) {
            byte[] data = file.readNBytes(limit + 1);
            if (data.length > limit) {
                throw SfiException.invalidArgument("file is too large");
            }
            return data;
        }
    }
}
