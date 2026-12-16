<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** A word and the language of its Latin letters and digits. */
final readonly class Entry
{
    public function __construct(public string $word, public string $language) {}
}
