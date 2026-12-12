<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/**
 * Trit streams are held as binary strings with one byte per trit, each byte
 * "\0", "\1" or "\2": compact, and fast to transform with strtr().
 */
final class Trits
{
    /** Strokes per code point: 3^13 = 1,594,323 > 0x10FFFF (spec §1). */
    public const STROKES = 13;

    /** @var array<string, string>|null packed byte (0-242) => 5 trit bytes */
    private static ?array $unpackMap = null;

    private function __construct()
    {
    }

    /** @return array<string, string> */
    private static function unpackMap(): array
    {
        if (self::$unpackMap === null) {
            $map = [];
            for ($b = 0; $b < 243; $b++) {
                $map[chr($b)] = chr(intdiv($b, 81) % 3) . chr(intdiv($b, 27) % 3)
                    . chr(intdiv($b, 9) % 3) . chr(intdiv($b, 3) % 3) . chr($b % 3);
            }
            self::$unpackMap = $map;
        }
        return self::$unpackMap;
    }

    /** True if any byte is >= 243, i.e. not a packed trit group. */
    public static function hasNonTritByte(string $data): bool
    {
        return strspn($data, self::validPackedBytes()) !== strlen($data);
    }

    private static function validPackedBytes(): string
    {
        static $bytes = null;
        if ($bytes === null) {
            $bytes = '';
            for ($b = 0; $b < 243; $b++) {
                $bytes .= chr($b);
            }
        }
        return $bytes;
    }

    /** Expands bytes that are all < 243 to 5 trits each (spec §4 order). */
    public static function expand(string $packed): string
    {
        return strtr($packed, self::unpackMap());
    }

    /**
     * Unpacks exactly `$count` trits (spec §4): length must be ceil(count/5),
     * no byte >= 243, and padding trits must be zero.
     */
    public static function unpack(string $data, int $count): string
    {
        if ($count < 0 || strlen($data) !== intdiv($count + 4, 5)) {
            throw SfiException::invalid('packed length does not match the trit count');
        }
        if (self::hasNonTritByte($data)) {
            throw SfiException::invalid('byte is not a packed trit group');
        }
        $all = self::expand($data);
        $padding = substr($all, $count);
        if ($padding !== '' && trim($padding, "\0") !== '') {
            throw SfiException::invalid('non-zero padding after the last trit');
        }
        return substr($all, 0, $count);
    }

    /** Packs trits (one byte each, 0-2) into bytes, zero-padding the last group. */
    public static function pack(string $trits): string
    {
        $n = strlen($trits);
        if (strspn($trits, "\0\1\2") !== $n) {
            throw SfiException::invalid('not a trit stream');
        }
        $trits .= str_repeat("\0", (5 - $n % 5) % 5);
        $out = '';
        for ($i = 0, $len = strlen($trits); $i < $len; $i += 5) {
            $out .= chr(ord($trits[$i]) * 81 + ord($trits[$i + 1]) * 27 + ord($trits[$i + 2]) * 9
                + ord($trits[$i + 3]) * 3 + ord($trits[$i + 4]));
        }
        return $out;
    }

    /** `$value` written in `$width` trits, most significant first. */
    public static function encode(int $value, int $width): string
    {
        if ($width < 0 || $value < 0 || ($width < 40 && $value >= 3 ** $width)) {
            throw SfiException::invalid('value does not fit in the trit width');
        }
        $out = '';
        for ($i = 0; $i < $width; $i++) {
            $out = chr($value % 3) . $out;
            $value = intdiv($value, 3);
        }
        return $out;
    }

    /**
     * The 13 strokes of a code point, most significant first.
     *
     * @return list<int>
     */
    public static function strokes(int $codePoint): array
    {
        $d = [];
        for ($i = self::STROKES - 1; $i >= 0; $i--) {
            $d[$i] = $codePoint % 3;
            $codePoint = intdiv($codePoint, 3);
        }
        ksort($d);
        return $d;
    }

    /** Renders trits as the digits "0", "1", "2" (for display and tests). */
    public static function toDigits(string $trits): string
    {
        return strtr($trits, "\0\1\2", '012');
    }
}
