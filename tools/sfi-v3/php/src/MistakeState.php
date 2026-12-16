<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * The number of mistakes between one start of a word and the query's starts.
 *
 * Bit i of each number stands for the query's letter i, so one step handles the
 * whole query (Hyyrö, "A bit-vector algorithm for computing Levenshtein and
 * Damerau edit distances", 2003). Proved in formal/Formal/Mistakes.lean.
 *
 * @internal
 */
final class MistakeState
{
    /**
     * The fewest mistakes against any start of the query. It never falls as
     * letters are added.
     */
    public readonly int $least;

    /** @var array<int, self> by the next letter's mask */
    public array $next = [];

    public function __construct(
        /** Against the whole query. */
        public readonly int $mistakes,
        /** The count rises by 1 from query letter i - 1 to i. */
        private readonly int $up,
        /** It falls by 1. */
        private readonly int $down,
        /** Letters i that, if next, make a useful swap with the last one. */
        private readonly int $swap,
    ) {
        $count = $least = $mistakes;
        // From the whole query back to none of it.
        for ($bit = PlaneTable::MAX_WORD_LENGTH - 1; $bit >= 0; $bit--) {
            $count += ($down >> $bit & 1) - ($up >> $bit & 1);
            $least = min($least, $count);
        }
        $this->least = $least;
    }

    /**
     * The next state's numbers. $equal has the query positions of the next
     * letter, and $full has all of them.
     *
     * @return array{int, int, int, int}
     */
    public function step(int $equal, int $full): array
    {
        $swapped = ($this->swap & $equal) << 1;
        $carried = ($equal & $this->up) + $this->up;
        $same = (($carried ^ $this->up) | $equal | $this->down | $swapped) & $full;
        $rise = $this->down | ($full & ~($same | $this->up));
        $fall = $same & $this->up;
        $last = ($full + 1) >> 1;
        $mistakes = $this->mistakes + ($rise & $last ? 1 : 0) - ($fall & $last ? 1 : 0);
        $rise = ($rise << 1 | 1) & $full;
        $fall = $fall << 1 & $full;
        return [$mistakes, $fall | ($full & ~($same | $rise)), $rise & $same, ~$same & ($equal >> 1)];
    }
}
