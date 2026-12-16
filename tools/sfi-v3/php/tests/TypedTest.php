<?php

declare(strict_types=1);

namespace Strokepack\Sfi\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Strokepack\Sfi\Entry;
use Strokepack\Sfi\Problem;
use Strokepack\Sfi\SealedIndexReader;
use Strokepack\Sfi\SfiException;
use Strokepack\Sfi\WordIndex;

/** Search for mistyped words. */
final class TypedTest extends TestCase
{
    private static function english(string ...$words): WordIndex
    {
        return WordIndex::build(array_map(static fn(string $w): Entry => new Entry($w, 'en'), $words));
    }

    /** @return list<string> */
    private static function typed(WordIndex $index, string $word): array
    {
        $found = $index->searchTyped($word, 'en');
        return array_map(static fn($m): string => "$m->word $m->mistakes", $found);
    }

    public function testVectors(): void
    {
        $v = VectorsTest::load('typed-vectors.json');
        $opened = SealedIndexReader::open(hex2bin($v['hex']), hex2bin($v['key']));
        // The same words again, in the order this library stores them.
        $built = WordIndex::build(array_map(static fn(array $e): Entry => new Entry(...$e), $v['entries']));
        self::assertGreaterThanOrEqual(60, count($v['queries']));
        foreach ($v['queries'] as $q) {
            $want = array_map(static fn(array $r): array => [...$v['entries'][$r[0]], $r[1]], $q['ranking']);
            self::assertCount(count($opened), $want);
            foreach ([1, 2, 7, 50, count($want), count($want) + 1] as $limit) {
                foreach ([$opened, $built] as $index) {
                    $found = $index->searchTyped($q['word'], $q['language'], $limit);
                    $got = array_map(static fn($m): array => [$m->word, $m->language, $m->mistakes], $found);
                    self::assertSame(array_slice($want, 0, $limit), $got, $q['word']);
                }
            }
        }
    }

    public function testAMistypedWordIsNearerThanAnotherWord(): void
    {
        $index = self::english('dog', 'cats');
        self::assertSame('dog', $index->search('cat', 'en', 1)[0]->word);
        self::assertSame(['cats 1', 'dog 3'], self::typed($index, 'cat'));
    }

    public function testMistakesThenFirstLetterThenWrongLetters(): void
    {
        $index = self::english('bat', 'cut', 'cats', 'cat', 'cot', 'coats', 'at');
        $want = ['cat 0', 'cats 1', 'cot 1', 'cut 1', 'at 1', 'bat 1', 'coats 2'];
        self::assertSame($want, self::typed($index, 'cat'));
    }

    /** @return iterable<array{string, string, int}> */
    public static function edges(): iterable
    {
        yield ['cat', 'Cat', 1];
        yield ['café', 'cafe', 1];
        yield ['café', "cafe\u{301}", 2];
        yield ['а', 'a', 1]; // the word is Cyrillic
        yield ['👍🏽', '👍', 1];
        yield ['ca', 'ac', 1];
        yield ['abc', 'ca', 3]; // swapped letters are not changed again
        yield ['null', 'nul', 1];
        yield ['0', '0', 0]; // PHP takes "0" for false, and digits for numbers
        yield ['120', '12', 1];
        yield ['1e3', '1000', 3];
        yield ['abcdefghijklmnopqrstuvwx', '漢', 24];
        yield ['abcdefghijklmnopqrstuvwx', 'bcdefghijklmnopqrstuvwxa', 2];
        yield ['a', 'abcdefghijklmnopqrstuvwx', 23];
    }

    #[DataProvider('edges')]
    public function testEdges(string $word, string $query, int $mistakes): void
    {
        self::assertSame(["$word $mistakes"], self::typed(self::english($word), $query));
    }

    /** @return iterable<array{string, string, int}> */
    public static function badQueries(): iterable
    {
        foreach (['', 'a b', "a\t", "ca\0t", "\u{378}", "\xFF", str_repeat('a', 25)] as $word) {
            yield [$word, 'en', 10];
        }
        foreach (['', 'xx', 'EN'] as $language) {
            yield ['cat', $language, 10];
        }
        foreach ([-1, 0, 1001] as $limit) {
            yield ['cat', 'en', $limit];
        }
    }

    #[DataProvider('badQueries')]
    public function testBadQueries(string $word, string $language, int $limit): void
    {
        try {
            self::english('cat')->searchTyped($word, $language, $limit);
        } catch (SfiException $e) {
            self::assertSame(Problem::InvalidArgument, $e->problem);
            return;
        }
        self::fail('accepted');
    }

    /** Mistakes * 32 + wrong letters, from the full table. */
    private static function textbook(string $query, string $word): int
    {
        $table = [];
        for ($k = 0; $k <= strlen($word); $k++) {
            for ($i = 0; $i <= strlen($query); $i++) {
                if ($k === 0 || $i === 0) {
                    $table[$k][$i] = 32 * ($k + $i);
                    continue;
                }
                $wrong = $word[$k - 1] === $query[$i - 1] ? 0 : 33;
                $best = min($table[$k - 1][$i - 1] + $wrong, $table[$k - 1][$i] + 32, $table[$k][$i - 1] + 32);
                if (
                    $k > 1 && $i > 1
                    && $word[$k - 1] === $query[$i - 2] && $word[$k - 2] === $query[$i - 1]
                ) {
                    $best = min($best, $table[$k - 2][$i - 2] + 32);
                }
                $table[$k][$i] = $best;
            }
        }
        return $table[strlen($word)][strlen($query)];
    }

    public function testAgainstTheTextbook(): void
    {
        // Few different letters make many ways to explain each word.
        $random = new \Random\Randomizer(new \Random\Engine\Mt19937(1));
        $make = static fn(): string => $random->getBytesFromString('abc', $random->getInt(1, 24));
        $words = array_values(array_unique(array_map(static fn(): string => $make(), range(1, 120))));
        $index = self::english(...$words);
        for ($n = 0; $n < 40; $n++) {
            $query = $make();
            $want = [];
            foreach ($words as $word) {
                $cost = self::textbook($query, $word);
                $want[] = [intdiv($cost, 32), $word[0] === $query[0] ? 0 : 1, $cost % 32, $word];
            }
            sort($want);
            $got = array_map(static fn($m): array => [$m->word, $m->mistakes], $index->searchTyped($query, 'en', 1000));
            self::assertSame(array_map(static fn(array $w): array => [$w[3], $w[0]], $want), $got);
        }
    }
}
