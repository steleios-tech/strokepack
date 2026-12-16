<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** One search result. */
final readonly class SearchMatch
{
    public function __construct(
        public string $word,
        public string $language,
        /** Strokes that are equal. */
        public int $equal,
        /** Strokes that are 45 degrees apart. */
        public int $near,
        /** 1 for the same letters in any language. For display only. */
        public float $cosine,
    ) {}
}
