<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/** An opened SFI file: the word index plus the visible header facts. */
final class SealedIndex
{
    public function __construct(
        public readonly FlatIndex $index,
        public readonly string $language,
        public readonly CipherSuite $suite,
    ) {
    }

    /** @return list<SearchMatch> */
    public function nearest(string $query, int $limit = 10): array
    {
        return $this->index->nearest($query, $limit);
    }
}
