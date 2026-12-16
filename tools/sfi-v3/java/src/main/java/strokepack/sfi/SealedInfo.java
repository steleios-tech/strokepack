package strokepack.sfi;

/** What anyone can see without the key. Nothing here is verified. */
public record SealedInfo(Suite suite, int words, int trits) {}
