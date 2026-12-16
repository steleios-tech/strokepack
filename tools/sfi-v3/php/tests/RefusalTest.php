<?php

declare(strict_types=1);

namespace Strokepack\Sfi\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Strokepack\Sfi\IndexCipher;
use Strokepack\Sfi\KeyFile;
use Strokepack\Sfi\PlaneTable;
use Strokepack\Sfi\Problem;
use Strokepack\Sfi\Score;
use Strokepack\Sfi\SealedIndexReader;
use Strokepack\Sfi\SfiException;
use Strokepack\Sfi\Suite;
use Strokepack\Sfi\WordIndex;

final class RefusalTest extends TestCase
{
    private static function assertRefused(Problem $problem, string $text, callable $run): void
    {
        try {
            $run();
        } catch (SfiException $e) {
            self::assertSame($problem, $e->problem, $e->getMessage());
            self::assertStringContainsString($text, $e->getMessage());
            return;
        }
        self::fail("accepted; wanted: $text");
    }

    private static function open(string $file): WordIndex
    {
        return SealedIndexReader::open($file, Writer::key());
    }

    /** @return list<string> */
    private static function words(WordIndex $index): array
    {
        $out = [];
        foreach ($index as $entry) {
            $out[] = "$entry->word $entry->language";
        }
        return $out;
    }

    /** @return iterable<string, array{Suite}> */
    public static function suites(): iterable
    {
        foreach (Suite::cases() as $suite) {
            yield $suite->label() => [$suite];
        }
    }

    #[DataProvider('suites')]
    public function testAnyChangedBitIsRefused(Suite $suite): void
    {
        $file = Writer::sample()->seal($suite, 2);
        self::assertSame(['a en', 'ab en'], self::words(self::open($file)));
        for ($i = 0; $i < strlen($file) * 8; $i++) {
            $bad = $file;
            $bad[$i >> 3] = chr(ord($bad[$i >> 3]) ^ 1 << ($i & 7));
            try {
                self::open($bad);
                self::fail("accepted bit $i");
            } catch (SfiException $e) {
                // Never BadContents: nothing may be decrypted before the tag.
                self::assertContains($e->problem, [Problem::NotSealedIndex, Problem::WrongKeyOrDamaged]);
            }
        }
    }

    #[DataProvider('suites')]
    public function testAnyOtherLengthIsRefused(Suite $suite): void
    {
        $file = Writer::sample()->seal($suite, 2);
        for ($n = 0; $n < strlen($file); $n++) {
            self::assertRefused(Problem::NotSealedIndex, '', fn() => self::open(substr($file, 0, $n)));
        }
        self::assertRefused(Problem::NotSealedIndex, 'length', fn() => self::open("$file\0"));
    }

    public function testWrongKeyAndDamageLookTheSame(): void
    {
        $file = Writer::sample()->seal(Suite::Sha384, 2);
        $damaged = $file;
        $damaged[30] = chr(ord($damaged[30]) ^ 1);
        // Relabelled, and padded so that only the other suite's tag can fail.
        $relabelled = $file . str_repeat("\0", 16);
        $relabelled[4] = "\x04";
        $message = 'wrong key or damaged index file';
        $wrong = str_repeat("\0", 32);
        self::assertRefused(Problem::WrongKeyOrDamaged, $message, fn() => SealedIndexReader::open($file, $wrong));
        self::assertRefused(Problem::WrongKeyOrDamaged, $message, fn() => self::open($damaged));
        self::assertRefused(Problem::WrongKeyOrDamaged, $message, fn() => self::open($relabelled));
        $short = fn() => SealedIndexReader::open($file, 'short');
        self::assertRefused(Problem::InvalidArgument, '32 bytes', $short);
    }

    public function testBadHeaders(): void
    {
        $cases = [[0, 'sfi', 'wrong magic']];
        foreach ([0, 1, 2, 4, 255] as $b) {
            $cases[] = [3, chr($b), "unsupported version $b"];
        }
        foreach ([0, 1, 2, 5, 255] as $b) {
            $cases[] = [4, chr($b), "unknown cipher suite $b"];
        }
        foreach ([0, 5_000_001, 0xFFFFFFFF] as $n) {
            $cases[] = [5, pack('N', $n), 'bad word count'];
        }
        foreach ([1_000_000_001, 0xFFFFFFFF] as $n) {
            $cases[] = [9, pack('N', $n), 'too long'];
        }
        foreach ([0, 1000, 1_000_000_000] as $n) {
            $cases[] = [9, pack('N', $n), 'length does not match'];
        }
        $file = Writer::sample()->seal(Suite::Sha384, 2);
        foreach ($cases as [$at, $value, $want]) {
            $bad = substr_replace($file, $value, $at, strlen($value));
            self::assertRefused(Problem::NotSealedIndex, $want, fn() => SealedIndexReader::info($bad));
            self::assertRefused(Problem::NotSealedIndex, $want, fn() => self::open($bad));
        }
        $short = fn() => SealedIndexReader::info(substr($file, 0, 24));
        self::assertRefused(Problem::NotSealedIndex, 'too short', $short);
    }

    /** @return iterable<array{string, int, Writer}> */
    public static function badContents(): iterable
    {
        $a = Writer::start('en', 97);
        $empty = Writer::empty();
        yield ['ends early', 1, $empty];
        yield ['ends early', 1, $a->withoutLast()];
        yield ['ends early', 2, $a->push(0, 3)];
        yield ['ends early', 5_000_000, $a->push(0, 3)];
        yield ['ends early', 1, Writer::start('en', 97, 98)->push(0, 3)];
        yield ['unknown language', 1, Writer::start('xx', 97)->push(0, 3)];
        yield ['bad language code', 1, $empty->push(0, 4)->push(0, 1)->push(26, 3)->push(0, 3)];
        yield ['bad language code', 1, $empty->push(0, 4)->push(2, 1)];
        yield ['not in order', 1, $empty->push(1, 4)->language('fr')->language('en')];
        yield ['not in order', 1, $empty->push(1, 4)->language('en')->language('en')];
        yield ['too many characters', 1, $empty->push(0, 4)->language('en')->push(65_536, 11)];
        yield ['bad character list', 1, Writer::start('en', 0x110000)];
        yield ['bad character list', 1, Writer::start('en', 0xD800, 0xDC00)];
        yield ['bad character list', 1, Writer::start('en', 97, 97)];
        yield ['bad character list', 1, Writer::start('en', 98, 97)];
        yield ['unsupported character', 1, Writer::start('en', 0)->push(0, 3)];
        yield ['unsupported character', 1, Writer::start('en', 0x20)->push(0, 3)];
        yield ['unsupported character', 1, Writer::start('en', 0x378)->push(0, 3)];
        yield ['bad language number', 1, Writer::two(97)->push(2, 1)->push(0, 3)];
        yield ['word is too long', 1, $a->push(24, 3)];
        yield ['bad character number', 1, Writer::start('en', 97, 98)->push(0, 3)->push(2, 1)];
        yield ['repeats a word', 2, $a->push(0, 3)->push(0, 3)];
        // A Hindi letter has its own plane, so "en" and "fr" are the same word.
        yield ['repeats a word', 2, Writer::two(0x915)->push(0, 1)->push(0, 3)->push(1, 1)->push(0, 3)];
        yield ['left over', 1, $a->push(0, 3)->push(0, 1)];
    }

    #[DataProvider('badContents')]
    public function testSignedFilesWithBadContents(string $want, int $words, Writer $stream): void
    {
        foreach (Suite::cases() as $suite) {
            $file = $stream->seal($suite, $words);
            self::assertRefused(Problem::BadContents, $want, fn() => self::open($file));
        }
    }

    public function testSignedFilesAtTheEdgeOpen(): void
    {
        $both = Writer::two(97)->push(0, 1)->push(0, 3)->push(1, 1)->push(0, 3)->seal(Suite::Sha512, 2);
        self::assertSame(['a en', 'a fr'], self::words(self::open($both)));
        $longest = Writer::start('zgh', 97)->push(23, 3)->seal(Suite::Sha384, 1);
        self::assertSame([str_repeat('a', 24) . ' zgh'], self::words(self::open($longest)));
        // Digits must not turn into PHP numbers anywhere.
        $digits = Writer::start('en', 0x30, 0x31)->push(1, 3)->push(1, 1)->push(0, 1)->seal(Suite::Sha384, 1);
        self::assertSame(['10 en'], self::words(self::open($digits)));
        self::assertSame('10', self::open($digits)->search('1', 'en')[0]->word);
    }

    public function testSignedFilesWithBadPacking(): void
    {
        $stream = Writer::start('en', 97)->push(0, 3);
        $trits = count($stream->trits);
        self::assertNotSame(0, $trits % 5, 'the test needs padding');
        foreach (Suite::cases() as $suite) {
            $good = $stream->packed($suite);
            $padded = substr($good, 0, -1) . chr(ord($good[-1]) + 1);
            foreach ([[$padded, 'padding'], ["\xF3" . substr($good, 1), 'trit group'], ["\xFF" . substr($good, 1), 'trit group']] as [$bad, $want]) {
                $file = Writer::sign($suite, 1, $trits, $bad);
                self::assertRefused(Problem::BadContents, $want, fn() => self::open($file));
            }
        }
    }

    /** 65,536 characters fit; a Latin letter in a second language is one too many. */
    public function testTooManyLetters(): void
    {
        $table = PlaneTable::shared();
        $index = new WordIndex($table);
        for ($cp = 0; count($index) < WordIndex::MAX_LETTERS; $cp++) {
            $c = mb_chr($cp, 'UTF-8');
            if ($c !== false && $table->info($c) !== null) {
                $index->add([$c], 'en');
            }
        }
        self::assertRefused(Problem::BadContents, 'too many characters', fn() => $index->add(['a'], 'fr'));
    }

    public function testKeyFiles(): void
    {
        $hex = str_repeat('0aF9', 16);
        foreach ([$hex, strtoupper($hex), "$hex\n", "$hex\r\n"] as $good) {
            self::assertSame(hex2bin($hex), KeyFile::parse($good));
        }
        $bad = [
            '', substr($hex, 1), "{$hex}0", "$hex\n\n", "$hex\r", " $hex", "0x$hex", "\u{FEFF}$hex",
            substr($hex, 1) . 'g', substr($hex, 2) . "\u{430}", "$hex\n" . str_repeat(' ', 100),
        ];
        foreach ($bad as $text) {
            self::assertRefused(Problem::KeyFile, '64 hex', fn() => KeyFile::parse($text));
        }
    }

    public function testKeysAreNeverShown(): void
    {
        $cipher = new IndexCipher(str_repeat('K', 32), Suite::Sha384);
        self::assertStringContainsString('[redacted]', print_r($cipher, true));
        $this->expectException(\LogicException::class);
        serialize($cipher);
    }

    public function testBadQueries(): void
    {
        $index = self::open(Writer::sample()->seal(Suite::Sha384, 2));
        foreach ([0, -1, 1001, PHP_INT_MAX] as $limit) {
            self::assertRefused(Problem::InvalidArgument, 'limit', fn() => $index->search('a', 'en', $limit));
        }
        foreach (['', str_repeat('a', 25), 'a b', "\t", "\0", "\u{378}", "a\xFF", "\xED\xA0\x80"] as $word) {
            self::assertRefused(Problem::InvalidArgument, 'word', fn() => $index->search($word, 'en'));
        }
        foreach (['', 'xx', 'EN', 'math', '*latin'] as $language) {
            $run = fn() => $index->search('a', $language);
            self::assertRefused(Problem::InvalidArgument, 'unknown language', $run);
        }
        // A query may use characters the index does not hold.
        self::assertCount(2, $index->search('中🚀', 'en', 1000));
    }

    public function testExactComparison(): void
    {
        $cases = [
            [0, 0, true], [3, -2, true], [1, -1, false], [-1, 1, true], [-2, 1, false], [-1, 0, false],
            [665_857, -470_832, true], // less than 0.000001 above 0
            [-665_857, 470_832, false],
        ];
        foreach ($cases as [$x, $y, $want]) {
            self::assertSame($want, Score::nonnegSqrt2($x, $y), "$x + {$y}√2");
        }
        $score = static fn(int $equal, int $near, int $length) => new Score($equal * 1024 + $near, $length);
        self::assertSame(-1, Score::bestFirst($score(312, 0, 24), $score(0, 0, 1)));
        self::assertSame(1, Score::bestFirst($score(0, 0, 1), $score(0, 312, 24)));
        self::assertSame(0, Score::bestFirst($score(0, 0, 1), $score(0, 0, 24)));
        self::assertSame(0, Score::bestFirst($score(26, 4, 4), $score(13, 2, 1)));
    }

    /** @return iterable<array{string}> */
    public static function brokenTables(): iterable
    {
        yield [''];
        yield ['languages en'];
        yield ["codes en\n61 7a *latin -"];
        yield ["languages en\n7a 61 *latin -"];
        yield ["languages en\n61 7a *latin -\n7a 7b special -"];
        yield ["languages en\n61 7a *greek -"];
        yield ["languages en\n61 7a *latin xx"];
        yield ["languages en\n61 7a *latin"];
        yield ["languages en\n61 7a *latin - more"];
        yield ["languages en\nzz 7a *latin -"];
    }

    #[DataProvider('brokenTables')]
    public function testBrokenPlaneTables(string $text): void
    {
        $this->expectException(\UnexpectedValueException::class);
        new PlaneTable($text);
    }
}
