<?php

declare(strict_types=1);

namespace Strokepack\Sfi\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Strokepack\Sfi\Entry;
use Strokepack\Sfi\PlaneTable;
use Strokepack\Sfi\Problem;
use Strokepack\Sfi\Score;
use Strokepack\Sfi\SealedIndexReader;
use Strokepack\Sfi\SealedIndexWriter;
use Strokepack\Sfi\SfiException;
use Strokepack\Sfi\Suite;
use Strokepack\Sfi\WordIndex;
use Strokepack\Sfi\WordList;

final class BuildTest extends TestCase
{
    /** @return array{array<string, mixed>, WordIndex} the shared word list, and an index of it */
    private static function vectors(): array
    {
        $v = VectorsTest::load('build-vectors.json');
        $entries = array_map(static fn(array $e): Entry => new Entry(...$e), $v['entries']);
        return [$v, WordIndex::build($entries)];
    }

    private static function assertInvalid(string $text, callable $run): void
    {
        try {
            $run();
        } catch (SfiException $e) {
            self::assertSame(Problem::InvalidArgument, $e->problem);
            self::assertStringContainsString($text, $e->getMessage());
            return;
        }
        self::fail("accepted; wanted: $text");
    }

    public function testFilesAreTheSameAsFromAnyBuilder(): void
    {
        [$v, $index] = self::vectors();
        self::assertCount($v['words'], $index);
        self::assertCount(2, $v['files']);
        foreach ($v['files'] as $f) {
            $suite = Suite::from($f['suite']);
            $file = SealedIndexWriter::sealWithNonce($index, hex2bin($v['key']), $suite, hex2bin($v['nonce']));
            self::assertTrue($f['hex'] === bin2hex($file), $suite->label());
        }
    }

    public function testSealedFilesOpenAgain(): void
    {
        [, $index] = self::vectors();
        foreach (Suite::cases() as $suite) {
            $file = SealedIndexWriter::seal($index, Writer::key(), $suite);
            $again = SealedIndexWriter::seal($index, Writer::key(), $suite);
            self::assertNotSame(substr($file, 13, 12), substr($again, 13, 12), 'a nonce was used twice');
            self::assertNotSame(substr($file, 25), substr($again, 25));
            $opened = SealedIndexReader::open($file, Writer::key());
            self::assertEquals(iterator_to_array($index), iterator_to_array($opened));
        }
    }

    /**
     * With a limit of every word nothing is skipped, so that ranking is the
     * full one. Smaller limits must give its start while scoring fewer words.
     */
    public function testSkippingBlocksNeverChangesAResult(): void
    {
        [$v, $index] = self::vectors();
        $skipped = 0;
        for ($i = 0; $i < count($v['entries']); $i += 9) {
            [$word, $language] = $v['entries'][$i];
            [$all, $scored] = $index->searchCounted($word, $language, 1000);
            self::assertSame([count($index), count($index)], [count($all), $scored]);
            foreach ([1, 2, 10, 50, 300, 600] as $limit) {
                [$found, $scored] = $index->searchCounted($word, $language, $limit);
                self::assertEquals(array_slice($all, 0, $limit), $found);
                $skipped += count($index) - $scored;
            }
        }
        self::assertGreaterThan(0, $skipped);
    }

    public function testWeightsOrderEveryPairExactly(): void
    {
        $pairs = [];
        for ($m = 0; $m <= 13; $m++) {
            for ($a = 0; $a <= 13 - $m; $a++) {
                $pairs[] = $m * 1024 + $a;
            }
        }
        self::assertCount(105, $pairs);
        foreach ($pairs as $p) {
            self::assertSame($p, Score::totalOfWeight(Score::weight($p)));
            foreach ($pairs as $q) {
                $want = Score::bestFirst(new Score($p, 1), new Score($q, 1));
                self::assertSame($want, Score::weight($q) <=> Score::weight($p));
            }
        }
    }

    public function testRowsArePairs(): void
    {
        $characters = [97, 0xDF, 0x548C, 0x1F680, 0x10FFFD];
        foreach ([0, 98, 0x4E2D, 0x10FFFF] as $q) {
            $want = array_map(static fn(int $c): int => Score::pair($q, $c), $characters);
            self::assertSame($want, Score::row($q, $characters));
        }
    }

    /** @return iterable<array{string, string}> */
    public static function badEntries(): iterable
    {
        yield ['', 'en'];
        yield ['a b', 'en'];
        yield [str_repeat('a', 25), 'en'];
        yield ["a\xFF", 'en'];
        yield ['a', 'xx'];
        yield ['a', 'emoji'];
    }

    #[DataProvider('badEntries')]
    public function testBadEntries(string $word, string $language): void
    {
        $entries = [new Entry('fine', 'en'), new Entry($word, $language)];
        self::assertInvalid('entry 1: ', static fn() => WordIndex::build($entries));
    }

    public function testBuildingLimits(): void
    {
        self::assertInvalid('at least one word', static fn() => WordIndex::build([]));
        $empty = new WordIndex(PlaneTable::shared());
        self::assertInvalid('at least one word', static fn() => SealedIndexWriter::seal($empty, Writer::key()));

        // A repeated word is kept once, with the first one's language.
        $index = WordIndex::build([new Entry('क', 'fr'), new Entry('क', 'en'), new Entry('क', 'fr')]);
        self::assertEquals([new Entry('क', 'fr')], iterator_to_array($index));
        self::assertInvalid('32 bytes', static fn() => SealedIndexWriter::seal($index, 'short'));

        // Digits must not turn into PHP numbers anywhere.
        $digits = WordIndex::build([new Entry('10', 'en'), new Entry('1', 'en')]);
        $opened = SealedIndexReader::open(SealedIndexWriter::seal($digits, Writer::key()), Writer::key());
        self::assertSame('10', $opened->search('10', 'en')[0]->word);
    }

    /** 65,536 characters fit; a Latin letter in a second language is one too many. */
    public function testTheMostLetters(): void
    {
        $table = PlaneTable::shared();
        $entries = [];
        for ($cp = 97; count($entries) < WordIndex::MAX_LETTERS; $cp++) {
            $c = mb_chr($cp, 'UTF-8');
            if ($c !== false && $table->info($c) !== null) {
                $entries[] = new Entry($c, 'en');
            }
        }
        self::assertCount(WordIndex::MAX_LETTERS, WordIndex::build($entries));
        $entries[] = new Entry('a', 'fr');
        self::assertInvalid('different characters', static fn() => WordIndex::build($entries));
    }

    public function testWordLists(): void
    {
        $a24 = str_repeat('a', 24);
        $list = WordList::parse("\u{FEFF}chat\tfr\r\nchat\n\n\r\nशांति\n$a24\n" . str_repeat('🚀', 25));
        $want = [new Entry('chat', 'fr'), new Entry('chat', 'en'), new Entry('शांति', 'en'), new Entry($a24, 'en')];
        self::assertEquals($want, $list->entries);
        self::assertSame(1, $list->tooLong);
        self::assertSame([], WordList::parse('')->entries);
    }

    /** @return iterable<array{string, string, string}> */
    public static function badLists(): iterable
    {
        yield ["fine\n\nnot fine", 'en', 'line 3: unsupported character'];
        yield ["a\ten\tx", 'en', 'line 1: too many tabs'];
        yield ["a\n\ten", 'en', 'line 2: word must be 1-24'];
        yield ["a\txx", 'en', 'line 1: unknown language'];
        yield ["a\t", 'en', 'line 1: unknown language'];
        yield ['a', 'EN', 'line 1: unknown language'];
        yield ["a\rb", 'en', 'line 1: unsupported character'];
        yield ["caf\xE9", 'en', 'not valid UTF-8'];
    }

    #[DataProvider('badLists')]
    public function testBadWordLists(string $text, string $language, string $want): void
    {
        self::assertInvalid($want, static fn() => WordList::parse($text, $language));
    }
}
