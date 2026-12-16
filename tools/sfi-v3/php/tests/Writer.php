<?php

declare(strict_types=1);

namespace Strokepack\Sfi\Tests;

use Strokepack\Sfi\Suite;

/**
 * Builds a stroke stream field by field, right or wrong, and signs it as a
 * faulty writer with the key could. Shares no code with the reader but Suite.
 */
final class Writer
{
    public const string NONCE = 'twelve bytes';

    /** @param list<int> $trits */
    private function __construct(public readonly array $trits = []) {}

    public static function key(): string
    {
        return str_repeat("\x09", 32);
    }

    public static function empty(): self
    {
        return new self();
    }

    /** One language, then the given code points. */
    public static function start(string $language, int ...$codePoints): self
    {
        $w = self::empty()->push(0, 4)->language($language)->push(count($codePoints) - 1, 11);
        foreach ($codePoints as $cp) {
            $w = $w->push($cp, 13);
        }
        return $w;
    }

    /** "a" and "ab" in English. */
    public static function sample(): self
    {
        return self::start('en', 97, 98)->push(0, 3)->push(0, 1)->push(1, 3)->push(0, 1)->push(1, 1);
    }

    /** English and French, then a list of one character. */
    public static function two(int $codePoint): self
    {
        return self::empty()->push(1, 4)->language('en')->language('fr')->push(0, 11)->push($codePoint, 13);
    }

    public function push(int $value, int $width): self
    {
        $digits = [];
        for ($i = 0; $i < $width; $i++) {
            array_unshift($digits, $value % 3);
            $value = intdiv($value, 3);
        }
        return new self([...$this->trits, ...$digits]);
    }

    public function language(string $code): self
    {
        $w = $this->push(strlen($code) - 2, 1);
        foreach (str_split($code) as $c) {
            $w = $w->push(ord($c) - 97, 3);
        }
        return $w;
    }

    public function withoutLast(): self
    {
        return new self(array_slice($this->trits, 0, -1));
    }

    public function packed(Suite $suite): string
    {
        $key = hash_hkdf($suite->hash(), self::key(), 32, "strokepack/index/v3/enc/{$suite->label()}");
        $zeros = str_repeat("\0", 2 * count($this->trits) + 64);
        $stream = openssl_encrypt($zeros, 'aes-256-ctr', $key, OPENSSL_RAW_DATA, self::NONCE . "\0\0\0\0");
        $secret = [];
        foreach (unpack('C*', (string) $stream) ?: [] as $b) {
            if ($b < 243) {
                array_push($secret, intdiv($b, 81), intdiv($b, 27) % 3, intdiv($b, 9) % 3, intdiv($b, 3) % 3, $b % 3);
            }
        }
        $out = '';
        foreach (array_chunk($this->trits, 5) as $i => $group) {
            $b = 0;
            for ($k = 0; $k < 5; $k++) {
                $b = $b * 3 + (isset($group[$k]) ? ($group[$k] + $secret[5 * $i + $k]) % 3 : 0);
            }
            $out .= chr($b);
        }
        return $out;
    }

    public static function sign(Suite $suite, int $words, int $trits, string $packed): string
    {
        $file = 'SFI' . pack('CCNN', 3, $suite->value, $words, $trits) . self::NONCE . $packed;
        $info = "strokepack/index/v3/mac/{$suite->label()}";
        $key = hash_hkdf($suite->hash(), self::key(), $suite->tagBytes(), $info);
        return $file . hash_hmac($suite->hash(), $file, $key, true);
    }

    public function seal(Suite $suite, int $words): string
    {
        return self::sign($suite, $words, count($this->trits), $this->packed($suite));
    }
}
