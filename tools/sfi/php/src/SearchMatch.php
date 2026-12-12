<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/** One search result: the word and its counts M (equal strokes) and A (45° apart). */
final class SearchMatch
{
    public function __construct(
        public readonly string $word,
        public readonly int $m,
        public readonly int $a,
    ) {
    }

    /** @return array{word: string, m: int, a: int} */
    public function toArray(): array
    {
        return ['word' => $this->word, 'm' => $this->m, 'a' => $this->a];
    }
}
