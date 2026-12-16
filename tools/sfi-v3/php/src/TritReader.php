<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** Reads fixed-width base-3 numbers from blocks of the digits 0, 1 and 2. */
final class TritReader
{
    private string $buffer = '';
    private int $at = 0;

    /**
     * @param \Generator<int, string> $blocks
     * @param int $remaining strokes in the stream; anything after them is padding
     */
    public function __construct(private readonly \Generator $blocks, private int $remaining) {}

    /** The next $width digits. */
    public function digits(int $width): string
    {
        if ($width > $this->remaining) {
            throw SfiException::badContents('stroke stream ends early');
        }
        $this->remaining -= $width;
        while (strlen($this->buffer) - $this->at < $width) {
            if (!$this->blocks->valid()) {
                throw SfiException::badContents('stroke stream ends early');
            }
            $this->buffer = substr($this->buffer, $this->at) . $this->blocks->current();
            $this->at = 0;
            $this->blocks->next();
        }
        $digits = substr($this->buffer, $this->at, $width);
        $this->at += $width;
        return $digits;
    }

    /** The next $width digits as a number; 0 for no digits. */
    public function number(int $width): int
    {
        return intval($this->digits($width), 3);
    }

    /** A number as $width digits. */
    public static function write(int $number, int $width): string
    {
        $digits = '';
        for (; $width > 0; $width--) {
            $digits = $number % 3 . $digits;
            $number = intdiv($number, 3);
        }
        return $digits;
    }

    public function finished(): bool
    {
        return $this->remaining === 0;
    }
}
