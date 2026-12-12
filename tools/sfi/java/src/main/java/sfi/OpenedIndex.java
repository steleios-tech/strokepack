package sfi;

/** An opened sealed index: the words, the file's language code and its cipher suite. */
public record OpenedIndex(FlatIndex index, String language, CipherSuite suite) {}
