<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * The order a builder stores words in (docs/index-format.md, "Word order").
 * Similar words sit together, so a search can skip more blocks.
 */
final class WordOrder
{
    /** Leading characters that place a word; its length is one coordinate more. */
    public const int CHARACTERS = 5;
    private const int BITS = 8;
    /** Coordinates the characters are spread over. */
    private const int STEPS = 16;

    /**
     * A coordinate from 1 to 16 for each code point, by its place among all
     * characters used.
     *
     * @param array<int, int> $uses how often each code point is used
     * @return array<int, int>
     */
    public static function coordinates(array $uses): array
    {
        ksort($uses);
        $total = array_sum($uses);
        $before = 0;
        $steps = [];
        foreach ($uses as $cp => $n) {
            $steps[$cp] = 1 + intdiv(self::STEPS * (2 * $before + $n), 2 * $total);
            $before += $n;
        }
        return $steps;
    }

    /**
     * Where a word lies on the Hilbert curve: John Skilling, "Programming the
     * Hilbert curve", AIP Conf. Proc. 707 (2004).
     *
     * @param list<int> $coordinates of at most the first 5 characters
     * @param int $length the whole word's
     */
    public static function key(array $coordinates, int $length): int
    {
        $x = array_pad($coordinates, self::CHARACTERS, 0);
        $x[] = 10 * $length; // at most 240
        for ($bit = self::BITS - 1; $bit > 0; $bit--) {
            $low = (1 << $bit) - 1;
            foreach ($x as $i => $v) {
                // Only $x[0] changes before its turn, and its turn is first.
                if (($v >> $bit & 1) === 1) {
                    $x[0] ^= $low;
                } else {
                    $t = ($x[0] ^ $v) & $low;
                    $x[0] ^= $t;
                    $x[$i] ^= $t;
                }
            }
        }
        $last = 0;
        foreach ($x as $i => $v) {
            $x[$i] = $last ^= $v;
        }
        $turn = 0;
        for ($bit = self::BITS - 1; $bit > 0; $bit--) {
            if (($last >> $bit & 1) === 1) {
                $turn ^= (1 << $bit) - 1;
            }
        }
        $key = 0;
        for ($bit = self::BITS - 1; $bit >= 0; $bit--) {
            foreach ($x as $v) {
                $key = $key << 1 | ($v ^ $turn) >> $bit & 1;
            }
        }
        return $key;
    }
}
