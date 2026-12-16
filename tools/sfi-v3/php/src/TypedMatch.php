<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** One result of WordIndex::searchTyped(). */
final readonly class TypedMatch
{
    public function __construct(
        public string $word,
        public string $language,
        /** Letters missing, extra or wrong, and neighbours swapped. */
        public int $mistakes,
    ) {}
}
