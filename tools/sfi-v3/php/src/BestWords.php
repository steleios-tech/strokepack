<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * The best words so far, and any that tie with the last of them. Many words
 * share a score, so only distinct scores are compared.
 */
final class BestWords
{
    /** @var array<int, list<string>> words by score: the packed total times 32, plus the length */
    private array $held = [];
    /** @var array<int, true> scores below $worst, which stay below it */
    private array $tooLow = [];
    /** The last score that can still be a result, once there are $limit words. */
    private ?Score $worst = null;

    public function __construct(private readonly int $limit) {}

    /** Whether nothing with this score or a lower one can be a result. */
    public function beats(Score $bound): bool
    {
        return $this->worst !== null && Score::bestFirst($bound, $this->worst) > 0;
    }

    /** @param array<int, non-empty-list<string>> $groups words by score */
    public function add(array $groups): void
    {
        $changed = false;
        foreach (array_diff_key($groups, $this->tooLow) as $id => $words) {
            if ($this->beats(self::score($id))) {
                $this->tooLow[$id] = true;
                continue;
            }
            $this->held[$id] = [...$this->held[$id] ?? [], ...$words];
            $changed = true;
        }
        if (!$changed) {
            return;
        }
        $kept = 0;
        $this->worst = null;
        foreach ($this->sorted() as [$score, $words, $id]) {
            if ($this->beats($score)) {
                unset($this->held[$id]);
                $this->tooLow[$id] = true;
                continue;
            }
            $kept += count($words);
            if ($this->worst === null && $kept >= $this->limit) {
                $this->worst = $score;
            }
        }
    }

    /** @return list<array{Score, list<string>, int}> best first; equal scores are neighbours */
    public function sorted(): array
    {
        $out = [];
        foreach ($this->held as $id => $words) {
            $out[] = [self::score($id), $words, $id];
        }
        usort($out, static fn(array $a, array $b): int => Score::bestFirst($a[0], $b[0]));
        return $out;
    }

    private static function score(int $id): Score
    {
        return new Score($id >> 5, $id & 31);
    }
}
