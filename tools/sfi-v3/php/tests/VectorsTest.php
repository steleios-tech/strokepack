<?php

declare(strict_types=1);

namespace Strokepack\Sfi\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Strokepack\Sfi\PlaneTable;
use Strokepack\Sfi\SealedIndexReader;

/** The vectors in the repository's tests/, which every reader must match. */
final class VectorsTest extends TestCase
{
    /** @return array<string, mixed> */
    public static function load(string $name): array
    {
        $text = file_get_contents(__DIR__ . "/../../../../tests/$name");
        return json_decode((string) $text, true, flags: JSON_THROW_ON_ERROR);
    }

    public function testFilesOpenToTheWordsTheyWereMadeFrom(): void
    {
        $v = self::load('index-vectors.json');
        self::assertCount(4, $v['files']);
        foreach ($v['files'] as $f) {
            $file = hex2bin($f['hex']);
            $index = SealedIndexReader::open($file, hex2bin($v['key']));
            $got = [];
            foreach ($index as $entry) {
                $got[] = [$entry->word, $entry->language];
            }
            self::assertSame($f['entries'], $got);
            self::assertCount(count($got), $index);
            $info = SealedIndexReader::info($file);
            self::assertSame([$f['suite'], count($got)], [$info->suite->value, $info->words]);
        }
    }

    public function testPlanes(): void
    {
        foreach (self::load('search-vectors.json')['entries'] as [$word, $language, $planes]) {
            $located = PlaneTable::shared()->locate($word, $language);
            self::assertSame($planes, implode(' ', array_column($located, 1)), $word);
            self::assertSame($word, implode('', array_column($located, 0)));
        }
    }

    /** @return iterable<array{int}> */
    public static function queries(): iterable
    {
        foreach (self::load('search-vectors.json')['queries'] as $i => $_) {
            yield [$i];
        }
    }

    #[DataProvider('queries')]
    public function testRankingsAtEveryLimit(int $number): void
    {
        $v = self::load('search-vectors.json');
        $index = SealedIndexReader::open(hex2bin($v['hex']), hex2bin($v['key']));
        $q = $v['queries'][$number];
        $want = array_map(
            static fn(array $r): array => [...array_slice($v['entries'][$r[0]], 0, 2), $r[1], $r[2]],
            $q['ranking'],
        );
        self::assertCount(count($index), $want);
        for ($limit = 1; $limit <= count($want) + 1; $limit++) {
            $found = $index->search($q['word'], $q['language'], $limit);
            $got = array_map(static fn($m): array => [$m->word, $m->language, $m->equal, $m->near], $found);
            self::assertSame(array_slice($want, 0, $limit), $got);
        }
        foreach ($found as $m) {
            $lengths = mb_strlen($m->word) * mb_strlen($q['word']);
            $cosine = ($m->equal + $m->near / sqrt(2)) / 13 / sqrt($lengths);
            self::assertEqualsWithDelta($cosine, $m->cosine, 1e-12);
        }
    }
}
