<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * Counts mistakes against one query. It works out each state only once.
 *
 * @internal
 */
final class MistypedQuery
{
    /** A mistake, in units that leave room for 24 wrong letters below it. */
    private const int MISTAKE = 32;

    /**
     * Two numbers are kept as one, the first times this plus the second: an
     * array for each pair would take ten times the memory. It is more than the
     * most words in an index.
     */
    private const int PAIR = 1 << 24;

    /** A bit for each letter of the query. */
    private readonly int $full;
    /** @var array<string, MistakeState> */
    private array $states = [];
    /** @var list<int> pairs of mistakes and the word's number in the tree */
    private array $found = [];
    /**
     * Pairs of numbers: words from one up to another that start alike. By the
     * fewest mistakes that any of them can have.
     *
     * @var array<int, list<int>>
     */
    private array $waiting = [];

    /** @param list<int> $masks the query positions of each letter of the index */
    public function __construct(private readonly array $masks, private readonly int $length)
    {
        $this->full = (1 << $length) - 1;
    }

    /**
     * Words by their numbers in the tree, up to the fewest mistakes that give
     * $wanted of them.
     *
     * @return list<array{int, int}> mistakes and number
     */
    public function nearest(LetterTree $tree, int $wanted): array
    {
        $start = new MistakeState($this->length, $this->full, 0, 0);
        $this->found = [];
        $this->waiting = [0 => [count($tree->words)]];
        $near = 0;
        // Words with no mistakes first, then up to one, and so on: every word
        // not found yet has more mistakes than all that are.
        for ($limit = 0; $limit <= PlaneTable::MAX_WORD_LENGTH && $near < $wanted; $limit++) {
            $branches = $this->waiting[$limit] ?? [];
            unset($this->waiting[$limit]);
            foreach ($branches as $pair) {
                $this->walk($tree, $limit, $start, intdiv($pair, self::PAIR), $pair % self::PAIR);
            }
            $near = 0;
            foreach ($this->found as $pair) {
                $near += $pair < ($limit + 1) * self::PAIR ? 1 : 0;
            }
        }
        $out = [];
        foreach ($this->found as $pair) {
            if ($pair < $limit * self::PAIR) {
                $out[] = [intdiv($pair, self::PAIR), $pair % self::PAIR];
            }
        }
        return $out;
    }

    /**
     * Counts each word of a branch, but leaves what starts with more than
     * $limit mistakes waiting.
     */
    private function walk(LetterTree $tree, int $limit, MistakeState $start, int $i, int $end): void
    {
        $path = [$start]; // the state after each letter
        $same = 0; // letters of the word that $path has the states for
        while ($i < $end) {
            $word = $tree->words[$i];
            $state = $path[$same];
            for ($at = 2 * $same + 1, $bytes = strlen($word); $at < $bytes; $at += 2) {
                $mask = $this->masks[ord($word[$at]) << 8 | ord($word[$at + 1])];
                $state = $state->next[$mask] ?? $this->next($state, $mask);
                $path[++$same] = $state;
                if ($state->least > $limit) {
                    // All words that start with these letters wait.
                    $first = $i;
                    $i = min($end, $tree->after($i + 1, $same));
                    $this->waiting[$state->least][] = $first * self::PAIR + $i;
                    break;
                }
            }
            if ($state->least <= $limit) {
                $this->found[] = $state->mistakes * self::PAIR + $i++;
            }
            if ($i < $end) {
                $same = ord($tree->shared[$i]);
            }
        }
    }

    private function next(MistakeState $state, int $mask): MistakeState
    {
        $numbers = $state->step($mask, $this->full);
        return $state->next[$mask] = $this->states[implode(' ', $numbers)] ??= new MistakeState(...$numbers);
    }

    /**
     * The fewest wrong letters among all the ways to explain a word with the
     * fewest mistakes: people drop, double and swap letters more often than
     * they replace them.
     */
    public function wrongLetters(string $word): int
    {
        $before = [];
        $previous = range(0, $this->length * self::MISTAKE, self::MISTAKE);
        $last = 0;
        for ($at = 1, $start = self::MISTAKE; $at < strlen($word); $at += 2, $start += self::MISTAKE) {
            $equal = $this->masks[ord($word[$at]) << 8 | ord($word[$at + 1])];
            $row = [$best = $start];
            for ($i = 0; $i < $this->length; $i++) {
                $across = $previous[$i] + ($equal >> $i & 1 ? 0 : self::MISTAKE + 1);
                $best = min($across, $previous[$i + 1] + self::MISTAKE, $best + self::MISTAKE);
                if ($i > 0 && $last >> $i & 1 && $equal >> ($i - 1) & 1) { // $last starts as 0
                    $best = min($best, $before[$i - 1] + self::MISTAKE);
                }
                $row[] = $best;
            }
            [$before, $previous, $last] = [$previous, $row, $equal];
        }
        return $previous[$this->length] % self::MISTAKE;
    }
}
