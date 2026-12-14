<?php

declare(strict_types=1);

namespace LangSphere\Sfi\Tests;

use LangSphere\Sfi\CipherSuite;
use LangSphere\Sfi\FlatIndex;
use LangSphere\Sfi\LanguagePlane;
use LangSphere\Sfi\SfiException;
use LangSphere\Sfi\SurfaceCipher;
use LangSphere\Sfi\Trits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Ranking arithmetic, search input validation and helpers. */
final class SearchTest extends TestCase
{
    /** @return iterable<string, array{int, int, bool}> */
    public static function sqrt2Cases(): iterable
    {
        yield 'zero' => [0, 0, true];
        yield 'both positive' => [3, 5, true];
        yield 'x pos, y neg, x wins' => [3, -2, true];       // 3 - 2.83
        yield 'x pos, y neg, y wins' => [2, -2, false];      // 2 - 2.83
        yield 'x pos, y neg, exact' => [0, -1, false];
        yield 'x neg, y pos, y wins' => [-2, 2, true];       // -2 + 2.83
        yield 'x neg, y pos, x wins' => [-3, 2, false];      // -3 + 2.83
        yield 'x neg, y zero' => [-1, 0, false];
        yield 'both negative' => [-1, -1, false];
        yield 'x zero, y neg' => [0, -5, false];
        yield 'x zero, y pos' => [0, 5, true];
        yield 'large near boundary +' => [1_414_214, -1_000_000, true];  // 1414214 > 1414213.56
        yield 'large near boundary -' => [1_414_213, -1_000_000, false];
        yield 'large neg boundary' => [-1_414_213, 1_000_000, true];
        yield 'large neg boundary 2' => [-1_414_214, 1_000_000, false];
    }

    #[DataProvider('sqrt2Cases')]
    public function testNonnegSqrt2(int $x, int $y, bool $expected): void
    {
        self::assertSame($expected, FlatIndex::nonnegSqrt2($x, $y));
    }

    public function testAtLeastMatchesFloatCosineOnSamples(): void
    {
        mt_srand(12345);
        for ($i = 0; $i < 2000; $i++) {
            [$l1, $l2] = [mt_rand(1, 24), mt_rand(1, 24)];
            $m1 = mt_rand(0, 13 * $l1);
            $a1 = mt_rand(0, 13 * $l1 - $m1);
            $m2 = mt_rand(0, 13 * $l2);
            $a2 = mt_rand(0, 13 * $l2 - $m2);
            $s1 = (2 * $m1 + $a1 * M_SQRT2) / sqrt($l1);
            $s2 = (2 * $m2 + $a2 * M_SQRT2) / sqrt($l2);
            if (abs($s1 - $s2) < 1e-9) {
                continue;
            }
            self::assertSame($s1 >= $s2, FlatIndex::atLeast($m1, $a1, $l1, $m2, $a2, $l2));
        }
    }

    public function testExactTieOrderedByCodePointsPrefixFirst(): void
    {
        // Query "a" against "a", "ab", "aa": compare only the first character.
        // "ab" and "aa" tie exactly (same length, same first char); "a" is best.
        $index = new FlatIndex([97, 98], ["\1\0", "\0\1", "\0\0", "\0"]);
        $got = array_map(static fn ($r) => $r->word, $index->nearest('a', 4));
        self::assertSame(['a', 'aa', 'ab', 'ba'], $got);
    }

    /** @return iterable<string, array{string}> */
    public static function badQueries(): iterable
    {
        yield 'empty' => [''];
        yield 'space' => ['a b'];
        yield 'punctuation' => ['cat!'];
        yield 'too long' => [str_repeat('a', 25)];
        yield 'invalid utf-8' => ["ca\xFF"];
        yield 'overlong utf-8' => ["\xC0\xAF"];
        yield 'encoded surrogate' => ["\xED\xA0\x80"];
        yield 'NUL' => ["a\0"];
        yield 'emoji' => ["\u{1F600}"];
    }

    #[DataProvider('badQueries')]
    public function testBadQueryRefused(string $q): void
    {
        $index = new FlatIndex([97], ["\0"]);
        $this->expectExceptionMessage('query must be 1-24 letters, marks or digits');
        $index->nearest($q, 1);
    }

    public function testLongestQueryAccepted(): void
    {
        $index = new FlatIndex([97], ["\0"]);
        $r = $index->nearest(str_repeat('é', 24), 1);
        self::assertSame('a', $r[0]->word);
    }

    /** @return iterable<string, array{int}> */
    public static function badLimits(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-1];
        yield 'over 1000' => [1001];
    }

    #[DataProvider('badLimits')]
    public function testBadLimitRefused(int $limit): void
    {
        $index = new FlatIndex([97], ["\0"]);
        $this->expectExceptionMessage('limit must be 1-1000');
        $index->nearest('a', $limit);
    }

    public function testLimitLargerThanIndex(): void
    {
        $index = new FlatIndex([97], ["\0"]);
        self::assertCount(1, $index->nearest('a', 1000));
    }

    /** @return iterable<string, array{list<int>, list<string>, string}> */
    public static function badIndexes(): iterable
    {
        yield 'empty alphabet' => [[], ["\0"], 'alphabet must hold 1-243 characters'];
        yield 'unsorted alphabet' => [[98, 97], ["\0"], 'alphabet must be sorted language-plane code points'];
        yield 'space' => [[32], ["\0"], 'alphabet must be sorted language-plane code points'];
        yield 'empty word' => [[97], [''], 'word must be 1-24 characters'];
        yield 'position beyond' => [[97], ["\1"], 'alphabet position beyond the alphabet'];
        yield 'repeated word' => [[97], ["\0", "\0"], 'repeated word'];
        // Position byte 49 is "1": a numeric-looking array key must not break the check.
        yield 'repeated numeric-looking word' => [[...range(0x41, 0x5A), ...range(0x61, 0x7A)], ['1', '1'], 'repeated word'];
    }

    /**
     * @param list<int>    $alphabet
     * @param list<string> $words
     */
    #[DataProvider('badIndexes')]
    public function testFlatIndexValidates(array $alphabet, array $words, string $msg): void
    {
        $this->expectExceptionMessage($msg);
        new FlatIndex($alphabet, $words);
    }

    /** @return iterable<string, array{int, bool}> */
    public static function planeCases(): iterable
    {
        yield 'a' => [0x61, true];
        yield 'digit 0' => [0x30, true];
        yield 'e acute' => [0xE9, true];
        yield 'combining acute' => [0x301, true];
        yield 'CJK' => [0x4E00, true];
        yield 'space' => [0x20, false];
        yield 'NUL' => [0, false];
        yield 'hyphen' => [0x2D, false];
        yield 'surrogate' => [0xD800, false];
        yield 'private use' => [0xE000, false];
        yield 'emoji' => [0x1F600, false];
        yield 'beyond max' => [0x110000, false];
        yield 'negative' => [-1, false];
    }

    #[DataProvider('planeCases')]
    public function testLanguagePlane(int $cp, bool $expected): void
    {
        self::assertSame($expected, LanguagePlane::contains($cp));
    }

    public function testStrokes(): void
    {
        self::assertSame(array_fill(0, 13, 0), Trits::strokes(0));
        self::assertSame([0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 2, 1], Trits::strokes(97)); // 97 = 81 + 9 + 6 + 1
        self::assertSame(array_fill(0, 13, 2), Trits::strokes(3 ** 13 - 1));
    }

    /** @return iterable<string, array{string, int, string}> */
    public static function badPacked(): iterable
    {
        yield 'too short' => ["\0", 6, 'packed length does not match the trit count'];
        yield 'too long' => ["\0\0", 5, 'packed length does not match the trit count'];
        yield 'byte 243' => ["\xF3", 5, 'byte is not a packed trit group'];
        yield 'padding trit' => ["\x01", 4, 'non-zero padding after the last trit'];
        yield 'negative count' => ['', -1, 'packed length does not match the trit count'];
    }

    #[DataProvider('badPacked')]
    public function testUnpackValidates(string $data, int $count, string $msg): void
    {
        $this->expectExceptionMessage($msg);
        Trits::unpack($data, $count);
    }

    public function testUnpackOrder(): void
    {
        self::assertSame("\2\2\2\2\2", Trits::unpack("\xF2", 5));
        self::assertSame("\1\0\0\0", Trits::unpack(chr(81), 4));
    }

    public function testDefaultSuiteIsAes256CtrSha384(): void
    {
        $c = new SurfaceCipher(str_repeat("\x07", 32));
        self::assertSame(CipherSuite::Aes256CtrSha384, $c->suite);
        self::assertSame(48, $c->suite->tagBytes());
        // Any other suite stays the caller's choice.
        $chacha = new SurfaceCipher(str_repeat("\x07", 32), CipherSuite::ChaCha20);
        self::assertSame(CipherSuite::ChaCha20, $chacha->suite);
    }

    public function testCipherHidesKeysFromDumps(): void
    {
        $c = new SurfaceCipher(str_repeat("\x07", 32));
        $dump = print_r($c, true);
        self::assertStringNotContainsString($c->encKey(), $dump);
        self::assertStringNotContainsString($c->macKey(), $dump);
        $this->expectException(\LogicException::class);
        serialize($c);
    }

    public function testSensitiveKeyNotInStackTrace(): void
    {
        $secret = str_repeat('S', 31);
        try {
            new SurfaceCipher($secret);
            self::fail('accepted a short key');
        } catch (SfiException $e) {
            self::assertStringNotContainsString($secret, $e->getTraceAsString());
        }
    }
}
