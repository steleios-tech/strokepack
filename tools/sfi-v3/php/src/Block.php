<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * A run of words, with what is needed for a score that none of them can beat.
 * A search skips a block that cannot reach the results. Skipping never changes
 * them (proved in formal/Formal/DonutBlocks.lean).
 */
final readonly class Block
{
    public const int SIZE = 256;

    /** @var list<int> the lengths that occur, ascending */
    private array $lengths;
    /** @var list<list<int>> the distinct letters at each position */
    private array $columns;

    /** @param list<string> $words as WordIndex stores them */
    public function __construct(public array $words)
    {
        $lengths = [];
        $columns = [];
        foreach ($words as $word) {
            $length = strlen($word) >> 1;
            $lengths[$length] = true;
            for ($k = 0, $at = 1; $k < $length; $k++, $at += 2) {
                $columns[$k][ord($word[$at]) << 8 | ord($word[$at + 1])] = true;
            }
        }
        ksort($lengths);
        $this->lengths = array_keys($lengths);
        $this->columns = array_values(array_map(array_keys(...), $columns));
    }

    /**
     * The best pair at each position, as if one word had them all, at the
     * length that scores best.
     *
     * @param list<array<int, int>> $weights Score::weight() of each query character with each letter
     */
    public function bound(array $weights): Score
    {
        $totals = [0];
        $total = 0;
        foreach ($weights as $k => $row) {
            if (!isset($this->columns[$k])) {
                break;
            }
            $best = 0;
            foreach ($this->columns[$k] as $letter) {
                if ($row[$letter] > $best) {
                    $best = $row[$letter];
                }
            }
            $totals[] = $total += Score::totalOfWeight($best);
        }
        $bound = null;
        $query = count($weights);
        foreach ($this->lengths as $length) {
            $score = new Score($totals[min($length, $query)], $length);
            if ($bound === null || Score::bestFirst($score, $bound) < 0) {
                $bound = $score;
            }
            if ($length >= $query) {
                break; // longer words have the same total, so they cannot be better
            }
        }
        return $bound ?? new Score(0, 1);
    }
}
