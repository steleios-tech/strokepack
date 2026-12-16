<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

final readonly class CharInfo
{
    public function __construct(
        /** A plane's code, or a rule such as "*latin". */
        public string $plane,
        /** What the character decides about the shared scripts in its word, or "-". */
        public string $mark,
    ) {}
}
