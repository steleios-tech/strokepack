<?php

declare(strict_types=1);

namespace LangSphere\Sfi\Tests;

use LangSphere\Sfi\CipherSuite;
use LangSphere\Sfi\SealedIndexReader;
use LangSphere\Sfi\SfiException;
use LangSphere\Sfi\Tests\Support\TestSealer;
use LangSphere\Sfi\Tests\Support\Vectors;
use LangSphere\Sfi\Trits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Header bounds (§2) and full validation of decrypted streams (§3, §4). */
final class ReaderValidationTest extends TestCase
{
    private const ALPHABET = [97, 98, 99]; // a b c

    // ---- Header ----

    /** @return iterable<string, array{string, int}> */
    public static function truncations(): iterable
    {
        foreach (array_keys(Vectors::suites()) as $suite) {
            $n = strlen(Vectors::file($suite));
            $t = CipherSuite::fromName($suite)->tagBytes();
            foreach (array_unique([0, 1, 3, 5, 6, 7, 20, 30, 61, 62, $n - $t - 1, $n - $t, $n - 33, $n - 32, $n - 1]) as $len) {
                yield "$suite to $len bytes" => [$suite, $len];
            }
        }
    }

    #[DataProvider('truncations')]
    public function testTruncatedFileRefused(string $suite, int $len): void
    {
        $this->expectException(SfiException::class);
        SealedIndexReader::open(substr(Vectors::file($suite), 0, $len), Vectors::key());
    }

    /** @return iterable<string, array{string, string}> */
    public static function extensions(): iterable
    {
        foreach (array_keys(Vectors::suites()) as $suite) {
            yield "$suite + zero byte" => [$suite, "\0"];
            yield "$suite + 5 bytes" => [$suite, "\0\0\0\0\0"];
            yield "$suite + newline" => [$suite, "\n"];
        }
    }

    #[DataProvider('extensions')]
    public function testExtendedFileRefused(string $suite, string $extra): void
    {
        $this->expectExceptionMessage('not a sealed index: length does not match the header');
        SealedIndexReader::open(Vectors::file($suite) . $extra, Vectors::key());
    }

    public function testWrongMagicRefused(): void
    {
        $bad = Vectors::file('chacha20');
        $bad[0] = 'X';
        $this->expectExceptionMessage('not a sealed index: wrong magic');
        SealedIndexReader::open($bad, Vectors::key());
    }

    /** @return iterable<string, array{string}> */
    public static function badLanguages(): iterable
    {
        foreach (['EN', 'e1', 'e-', "e\n", "en\n", 'éx', "\0\0", 'eN', 'abc ', 'a', '', 'abcd'] as $lang) {
            yield bin2hex($lang) => [$lang];
        }
    }

    #[DataProvider('badLanguages')]
    public function testBadLanguageRefused(string $lang): void
    {
        // Valid tag: proves the header check, not the MAC, refuses it.
        $file = TestSealer::seal(Vectors::key(), CipherSuite::ChaCha20, $this->validStream(), 1, $lang);
        $this->expectException(SfiException::class);
        $this->expectExceptionMessageMatches('/^not a sealed index: /');
        SealedIndexReader::open($file, Vectors::key());
    }

    /** @return iterable<string, array{string}> */
    public static function goodLanguages(): iterable
    {
        foreach (['en', 'de', 'zh', 'fil', 'zzz'] as $lang) {
            yield $lang => [$lang];
        }
    }

    #[DataProvider('goodLanguages')]
    public function testGoodLanguageAccepted(string $lang): void
    {
        $file = TestSealer::seal(Vectors::key(), CipherSuite::ChaCha20, $this->validStream(), 1, $lang);
        self::assertSame($lang, SealedIndexReader::open($file, Vectors::key())->language);
    }

    /** @return iterable<string, array{int, string}> */
    public static function badWordCounts(): iterable
    {
        yield 'zero' => [0, 'bad word count'];
        yield 'max + 1' => [5_000_001, 'bad word count'];
        yield 'uint32 max' => [0xFFFFFFFF, 'bad word count'];
    }

    #[DataProvider('badWordCounts')]
    public function testBadWordCountRefused(int $words, string $msg): void
    {
        $file = TestSealer::seal(Vectors::key(), CipherSuite::ChaCha20, $this->validStream(), $words);
        $this->expectExceptionMessage('not a sealed index: ' . $msg);
        SealedIndexReader::open($file, Vectors::key());
    }

    public function testMaxWordCountPassesTheHeader(): void
    {
        // 5,000,000 words is a legal header value; this stream holds one, so it fails later.
        $file = TestSealer::seal(Vectors::key(), CipherSuite::ChaCha20, $this->validStream(), 5_000_000);
        $this->assertDamaged($file, 'trit stream ends early');
    }

    public function testOverlongStreamRefused(): void
    {
        $header = TestSealer::header(CipherSuite::ChaCha20, 'en', 1, SealedIndexReader::MAX_TRITS + 1, Vectors::nonce());
        $this->expectExceptionMessage('not a sealed index: stroke stream too long');
        SealedIndexReader::open($header . str_repeat("\0", 32), Vectors::key());
    }

    public function testTritCountMismatchRefused(): void
    {
        $file = Vectors::file('aes-256-ctr');
        // Header (bytes 12-15) says 359 trits (0x167); 354 needs one byte fewer: length mismatch.
        self::assertSame('00000167', bin2hex(substr($file, 12, 4)));
        $file[15] = "\x62";
        $this->expectExceptionMessage('not a sealed index: length does not match the header');
        SealedIndexReader::open($file, Vectors::key());
    }

    public function testBadKeyLengthRefused(): void
    {
        $this->expectExceptionMessage('key must be 32 bytes');
        SealedIndexReader::open(Vectors::file('chacha20'), str_repeat("\x07", 31));
    }

    // ---- Decrypted stream (valid tag, invalid content) ----

    /** @return iterable<string, array{string, int, string}> name => [plain stream, word count, reason] */
    public static function badStreams(): iterable
    {
        $a = self::ALPHABET;
        yield 'unsorted alphabet' => [TestSealer::stream([98, 97], [[0]]), 1, 'alphabet must be sorted with no repeats'];
        yield 'repeated alphabet' => [TestSealer::stream([97, 97], [[0]]), 1, 'alphabet must be sorted with no repeats'];
        yield 'space in alphabet' => [TestSealer::stream([32, 97], [[1]]), 1, 'alphabet character not on the language plane'];
        yield 'punctuation in alphabet' => [TestSealer::stream([46], [[0]]), 1, 'alphabet character not on the language plane'];
        yield 'surrogate in alphabet' => [TestSealer::stream([0xD800], [[0]]), 1, 'alphabet character not on the language plane'];
        yield 'beyond U+10FFFF' => [TestSealer::stream([0x110000], [[0]]), 1, 'alphabet character not on the language plane'];
        yield 'max 13-trit value' => [TestSealer::stream([3 ** 13 - 1], [[0]]), 1, 'alphabet character not on the language plane'];
        yield 'unassigned code point' => [TestSealer::stream([0x0378], [[0]]), 1, 'alphabet character not on the language plane'];
        yield 'position = size' => [TestSealer::stream($a, [[3]]), 1, 'alphabet position beyond the alphabet'];
        yield 'position 242' => [TestSealer::stream($a, [[0, 242]]), 1, 'alphabet position beyond the alphabet'];
        yield 'word of 25' => [TestSealer::stream($a, [array_fill(0, 25, 0)]), 1, 'word longer than 24'];
        yield 'word of 27' => [TestSealer::stream($a, [array_fill(0, 27, 0)]), 1, 'word longer than 24'];
        yield 'repeated word' => [TestSealer::stream($a, [[0, 1], [2], [0, 1]]), 3, 'repeated word'];
        yield 'one trailing trit' => [TestSealer::stream($a, [[0]]) . "\0", 1, 'index stream has trailing strokes'];
        yield 'extra word' => [TestSealer::stream($a, [[0], [1]]), 1, 'index stream has trailing strokes'];
        yield 'missing word' => [TestSealer::stream($a, [[0]]), 2, 'trit stream ends early'];
        yield 'word cut short' => [substr(TestSealer::stream($a, [[0, 1]]), 0, -1), 1, 'trit stream ends early'];
        yield 'alphabet cut short' => [substr(TestSealer::stream($a, [[0]]), 0, 20), 1, 'trit stream ends early'];
        yield 'empty stream' => ['', 1, 'trit stream ends early'];
    }

    #[DataProvider('badStreams')]
    public function testInvalidDecryptedStreamRefused(string $plain, int $words, string $reason): void
    {
        foreach (CipherSuite::cases() as $suite) {
            $this->assertDamaged(TestSealer::seal(Vectors::key(), $suite, $plain, $words), $reason);
        }
    }

    public function testPackedByteAbove242Refused(): void
    {
        foreach ([243, 255] as $b) {
            $file = TestSealer::seal(
                Vectors::key(),
                CipherSuite::ChaCha20,
                $this->validStream(),
                1,
                tamper: static fn (string $p): string => chr($b) . substr($p, 1),
            );
            $this->assertDamaged($file, 'byte is not a packed trit group');
        }
    }

    public function testNonZeroPaddingRefused(): void
    {
        $plain = $this->validStream();
        self::assertNotSame(0, strlen($plain) % 5, 'stream must end in a partial group');
        $file = TestSealer::seal(
            Vectors::key(),
            CipherSuite::Aes256Ctr,
            $plain,
            1,
            tamper: static fn (string $p): string => substr($p, 0, -1) . chr(ord($p[strlen($p) - 1]) + 1),
        );
        $this->assertDamaged($file, 'non-zero padding after the last trit');
    }

    public function testValidSealedStreamsOpen(): void
    {
        $max = range(0x4E00, 0x4E00 + 242); // CJK ideographs: 243 letters
        $words = [array_fill(0, 24, 242), [0], [0, 0], [242]];
        foreach (CipherSuite::cases() as $suite) {
            $file = TestSealer::seal(Vectors::key(), $suite, TestSealer::stream($max, $words), 4, 'zh');
            $index = SealedIndexReader::open($file, Vectors::key())->index;
            self::assertSame($max, $index->alphabet());
            self::assertSame(4, $index->count());
            self::assertSame(str_repeat(mb_chr(0x4E00 + 242), 24), $index->word(0));
        }
    }

    public function testMarksAndNumbersAreOnThePlane(): void
    {
        // 0x0301 combining acute (Mn), 0x0663 Arabic-Indic three (Nd), 0x2160 Roman one (Nl), 0x00B2 superscript two (No).
        $alphabet = [0x00B2, 0x0301, 0x0663, 0x2160];
        $file = TestSealer::seal(Vectors::key(), CipherSuite::ChaCha20, TestSealer::stream($alphabet, [[0, 1, 2, 3]]), 1);
        self::assertSame($alphabet, SealedIndexReader::open($file, Vectors::key())->index->alphabet());
    }

    private function validStream(): string
    {
        return TestSealer::stream(self::ALPHABET, [[0, 1]]);
    }

    private function assertDamaged(string $file, string $reason): void
    {
        try {
            SealedIndexReader::open($file, Vectors::key());
            self::fail('opened an invalid index: expected ' . $reason);
        } catch (SfiException $e) {
            self::assertSame(SfiException::DAMAGED, $e->getMessage());
            self::assertSame($reason, $e->reason());
        }
    }

    public function testTritsHelperRoundTrip(): void
    {
        $t = "\2\1\0\2\1\2\2";
        self::assertSame($t, Trits::unpack(Trits::pack($t), strlen($t)));
    }
}
