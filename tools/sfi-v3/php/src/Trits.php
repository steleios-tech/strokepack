<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** Trits (base-3 digits), five to a byte. */
final class Trits
{
    public const int PER_BYTE = 5;
    /** Per character: 3^13 > 0x10FFFF. */
    public const int STROKES = 13;
    /** 3^5: a packed byte is always below this. */
    private const int BYTE_STATES = 243;

    public static function packedBytes(int $count): int
    {
        return intdiv($count + self::PER_BYTE - 1, self::PER_BYTE);
    }

    /** The fewest trits that can number $count things; none for a single one. */
    public static function widthFor(int $count): int
    {
        $width = 0;
        for ($states = 1; $states < $count; $states *= 3) {
            $width++;
        }
        return $width;
    }

    /** Refuses bytes of 243 or more and padding that is not 0. */
    public static function checkPacked(string $packed, int $count): void
    {
        if (strlen($packed) !== self::packedBytes($count)) {
            throw SfiException::invalidArgument('packed length does not match the trit count');
        }
        if (preg_match('/[\xF3-\xFF]/', $packed) !== 0) {
            throw SfiException::badContents('a byte is not a packed trit group');
        }
        $padding = strlen($packed) * self::PER_BYTE - $count;
        if ($padding > 0 && ord($packed[-1]) % 3 ** $padding !== 0) {
            throw SfiException::badContents('padding is not zero');
        }
    }

    /**
     * A table for strtr() from each packed byte to its five trits, most
     * significant first, written with the three bytes of $alphabet.
     *
     * @return array<string, string>
     */
    public static function expansion(string $alphabet): array
    {
        $table = [];
        for ($b = 0; $b < self::BYTE_STATES; $b++) {
            $trits = '';
            foreach ([81, 27, 9, 3, 1] as $power) {
                $trits .= $alphabet[intdiv($b, $power) % 3];
            }
            $table[chr($b)] = $trits;
        }
        return $table;
    }

    /**
     * The packed byte for each five digits, such as "00012".
     *
     * @return array<array-key, string>
     */
    public static function packing(): array
    {
        $table = [];
        for ($b = 0; $b < self::BYTE_STATES; $b++) {
            $table[str_pad(base_convert((string) $b, 10, 3), self::PER_BYTE, '0', STR_PAD_LEFT)] = chr($b);
        }
        return $table;
    }
}
