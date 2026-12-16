<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** What anyone can see without the key. Nothing here is verified. */
final readonly class SealedInfo
{
    public function __construct(public Suite $suite, public int $words, public int $trits) {}
}
