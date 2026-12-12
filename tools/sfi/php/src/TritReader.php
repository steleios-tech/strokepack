<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/** Reads fixed-width base-3 numbers from a trit string, most significant first. */
final class TritReader
{
    private int $pos = 0;

    public function __construct(private readonly string $trits)
    {
    }

    public function read(int $width): int
    {
        if ($width < 1 || $this->pos + $width > strlen($this->trits)) {
            throw SfiException::invalid('trit stream ends early');
        }
        $v = 0;
        for ($end = $this->pos + $width; $this->pos < $end; $this->pos++) {
            $v = $v * 3 + ord($this->trits[$this->pos]);
        }
        return $v;
    }

    public function atEnd(): bool
    {
        return $this->pos === strlen($this->trits);
    }
}
