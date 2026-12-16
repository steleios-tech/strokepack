<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** Strokes a query and a word have in common, compared without rounding. */
final class Score
{
    /** Above 13 * 24, so packed counts can be added. */
    private const int PACK = 1024;
    /** Strokes looked up at once, and how many ways they can be drawn. */
    private const int LOW = 6;
    private const int LOW_STATES = 729;

    /** @var array<int, int> by weight() */
    private static array $totals = [];

    /** Strokes that are equal. */
    public readonly int $equal;
    /** Strokes that are 45 degrees apart. */
    public readonly int $near;

    /** @param int $total a sum of pair() values */
    public function __construct(int $total, public readonly int $length)
    {
        $this->equal = intdiv($total, self::PACK);
        $this->near = $total % self::PACK;
    }

    /** The last $strokes strokes two code points have in common, as equal * PACK + near. */
    public static function pair(int $p, int $q, int $strokes = Trits::STROKES): int
    {
        $total = 0;
        for ($i = 0; $i < $strokes; $i++) {
            $a = $p % 3; // 0 is '\', 1 is '|', 2 is '/'
            $b = $q % 3;
            if ($a === $b) {
                $total += self::PACK;
            } elseif ($a === 1 || $b === 1) {
                $total++;
            }
            $p = intdiv($p, 3);
            $q = intdiv($q, 3);
        }
        return $total;
    }

    /**
     * pair() of one code point with each of $codePoints. The strokes are
     * compared in two parts, because few parts are distinct.
     *
     * @param list<int> $codePoints
     * @return list<int>
     */
    public static function row(int $query, array $codePoints): array
    {
        $low = [];
        for ($i = 0; $i < self::LOW_STATES; $i++) {
            $low[] = self::pair($query % self::LOW_STATES, $i, self::LOW);
        }
        $high = [];
        $row = [];
        foreach ($codePoints as $cp) {
            $part = intdiv($cp, self::LOW_STATES);
            $high[$part] ??= self::pair(intdiv($query, self::LOW_STATES), $part, Trits::STROKES - self::LOW);
            $row[] = $high[$part] + $low[$cp % self::LOW_STATES];
        }
        return $row;
    }

    /**
     * Orders the pairs of two characters exactly as equal + near / sqrt(2)
     * does: with at most 13 strokes, 29/41 is close enough. A test checks all
     * 105.
     *
     * @param int $total a pair() value
     */
    public static function weight(int $total): int
    {
        return 41 * intdiv($total, self::PACK) + 29 * ($total % self::PACK);
    }

    /** The pair() value with this weight; each has its own. */
    public static function totalOfWeight(int $weight): int
    {
        if (self::$totals === []) {
            for ($equal = 0; $equal <= Trits::STROKES; $equal++) {
                for ($near = 0; $near <= Trits::STROKES - $equal; $near++) {
                    $total = $equal * self::PACK + $near;
                    self::$totals[self::weight($total)] = $total;
                }
            }
        }
        return self::$totals[$weight];
    }

    /** Decides 0 <= x + y * sqrt(2) exactly. Values stay below 2^25. */
    public static function nonnegSqrt2(int $x, int $y): bool
    {
        return $x >= 0
            ? $y >= 0 || 2 * $y * $y <= $x * $x
            : $y > 0 && $x * $x <= 2 * $y * $y;
    }

    /** Negative when $s is the better score (proved in formal/Formal/Alignment.lean). */
    public static function bestFirst(self $s, self $t): int
    {
        // (2M + A√2)² = (4M² + 2A²) + 4MA√2, cross-multiplied by the lengths.
        $x = (4 * $s->equal ** 2 + 2 * $s->near ** 2) * $t->length
            - (4 * $t->equal ** 2 + 2 * $t->near ** 2) * $s->length;
        $y = 4 * $s->equal * $s->near * $t->length - 4 * $t->equal * $t->near * $s->length;
        if (!self::nonnegSqrt2($x, $y)) {
            return 1;
        }
        return self::nonnegSqrt2(-$x, -$y) ? 0 : -1;
    }

    /** For display only, never for ranking. */
    public function cosine(int $queryLength): float
    {
        return ($this->equal + $this->near * M_SQRT1_2)
            / (Trits::STROKES * sqrt($this->length * $queryLength));
    }
}
