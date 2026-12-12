package sfi;

/** One search result: the word, its equal-stroke count M and its 45° count A. */
public record Match(String word, int m, int a) {}
