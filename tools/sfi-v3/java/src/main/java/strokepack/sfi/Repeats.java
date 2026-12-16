package strokepack.sfi;

import java.util.Arrays;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Finds repeated words, as numbers. The multiplier is random, so a word list
 * cannot be written to make every word collide. It never affects the result:
 * words with equal hashes are still compared.
 */
final class Repeats {
    /** Hashes, and word numbers + 1, or 0 for an empty slot. At most half full. */
    private int[] hashes = new int[256];
    private int[] held = new int[256]; // the size is a power of 2
    private int used;
    private final int multiplier = ThreadLocalRandom.current().nextInt() | 1;

    /**
     * Adds a word, or returns false if it equals an earlier one.
     *
     * @param number the word's number; every earlier one has been added
     * @param positions the letters of all words, this one from start to end
     * @param ends where each earlier word ends
     */
    boolean add(int number, char[] positions, int start, int end, int[] ends) {
        if (2 * (used + 1) > held.length) {
            grow();
        }
        int hash = end - start;
        for (int at = start; at < end; at++) {
            hash = hash * multiplier + positions[at] + 1;
        }
        hash = (hash ^ hash >>> 16) * 0x9e3779b1;
        int mask = held.length - 1;
        int slot = hash & mask;
        for (; held[slot] != 0; slot = slot + 1 & mask) {
            int other = held[slot] - 1;
            if (hashes[slot] == hash && Arrays.equals(positions, start, end,
                    positions, other == 0 ? 0 : ends[other - 1], ends[other])) {
                return false;
            }
        }
        hashes[slot] = hash;
        held[slot] = number + 1;
        used++;
        return true;
    }

    private void grow() {
        int[] oldHashes = hashes;
        int[] oldHeld = held;
        hashes = new int[oldHeld.length * 2];
        held = new int[oldHeld.length * 2];
        int mask = held.length - 1;
        for (int i = 0; i < oldHeld.length; i++) {
            if (oldHeld[i] != 0) {
                int slot = oldHashes[i] & mask;
                while (held[slot] != 0) {
                    slot = slot + 1 & mask;
                }
                hashes[slot] = oldHashes[i];
                held[slot] = oldHeld[i];
            }
        }
    }
}
