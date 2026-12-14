<?php

declare(strict_types=1);

namespace LangSphere\Sfi\Tests;

use LangSphere\Sfi\CipherSuite;
use LangSphere\Sfi\KeyFile;
use LangSphere\Sfi\SealedIndexReader;
use LangSphere\Sfi\SfiException;
use LangSphere\Sfi\SurfaceCipher;
use LangSphere\Sfi\Tests\Support\TestSealer;
use LangSphere\Sfi\Tests\Support\Vectors;
use LangSphere\Sfi\Trits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\TestCase;

/** docs/sfi/vectors.json, byte for byte, for every cipher suite. */
final class ConformanceTest extends TestCase
{
    public function testEverySuitePublishedWithMatchingIds(): void
    {
        $ids = [];
        foreach (Vectors::suites() as $name => $s) {
            $ids[$name] = $s['id'];
        }
        self::assertSame(
            ['aes-256-ctr' => 1, 'chacha20' => 2, 'aes-256-ctr-sha384' => 3, 'aes-256-ctr-sha512' => 4],
            $ids,
        );
        self::assertCount(count($ids), CipherSuite::cases());
        foreach ($ids as $name => $id) {
            $suite = CipherSuite::from($id);
            self::assertSame($suite, CipherSuite::fromName($name));
            self::assertSame(Vectors::suites()[$name]['hash'], $suite->hash());
            self::assertSame(Vectors::suites()[$name]['tagBytes'], $suite->tagBytes());
        }
        self::assertSame(SurfaceCipher::KDF_LABEL, Vectors::all()['kdfLabel']);
    }

    #[DataProviderExternal(Vectors::class, 'suiteNames')]
    public function testSubKeys(string $suite): void
    {
        $c = new SurfaceCipher(Vectors::key(), CipherSuite::fromName($suite));
        self::assertSame(Vectors::suites()[$suite]['encKey'], bin2hex($c->encKey()));
        self::assertSame(Vectors::suites()[$suite]['macKey'], bin2hex($c->macKey()));
        self::assertSame(Vectors::suites()[$suite]['tagBytes'], strlen($c->macKey()));
    }

    public function testSha256SuitesShareTheTopLevelMacKey(): void
    {
        self::assertSame(Vectors::all()['macKey'], Vectors::suites()['chacha20']['macKey']);
        self::assertSame(Vectors::all()['macKey'], Vectors::suites()['aes-256-ctr']['macKey']);
    }

    #[DataProviderExternal(Vectors::class, 'suiteNames')]
    public function testRawKeystreamBytes(string $suite): void
    {
        $s = Vectors::suites()[$suite];
        $bytes = CipherSuite::from($s['id'])->keystreamBytes((string) hex2bin($s['encKey']), Vectors::nonce(), 0, 32);
        self::assertSame($s['keystreamBytes'], bin2hex($bytes));
    }

    #[DataProviderExternal(Vectors::class, 'suiteNames')]
    public function testKeystreamChunksAreContiguous(string $suite): void
    {
        // Block offsets via the IV counter must equal one long run from block 0.
        $cs = CipherSuite::fromName($suite);
        $key = str_repeat("\x42", 32);
        $long = $cs->keystreamBytes($key, Vectors::nonce(), 0, 2 * CipherSuite::chunkBytes());
        $second = $cs->keystreamBytes($key, Vectors::nonce(), $cs->blocksPerChunk(), CipherSuite::chunkBytes());
        self::assertSame(substr($long, CipherSuite::chunkBytes()), $second);
    }

    #[DataProviderExternal(Vectors::class, 'suiteNames')]
    public function testKeystreamTrits(string $suite): void
    {
        $c = new SurfaceCipher(Vectors::key(), CipherSuite::fromName($suite));
        $ks = $c->keystream(Vectors::nonce(), 40);
        self::assertSame(Vectors::suites()[$suite]['keystream'], Trits::toDigits($ks));
        // A longer request is a prefix-extension of a shorter one (crosses a chunk boundary).
        $long = $c->keystream(Vectors::nonce(), 400_000);
        self::assertSame($ks, substr($long, 0, 40));
        self::assertSame(400_000, strlen($long));
    }

    #[DataProviderExternal(Vectors::class, 'suiteNames')]
    public function testOpenWordsAlphabetLanguage(string $suite): void
    {
        $sealed = SealedIndexReader::open(Vectors::file($suite), Vectors::key());
        self::assertSame(Vectors::all()['language'], $sealed->language);
        self::assertSame(CipherSuite::fromName($suite), $sealed->suite);
        self::assertSame(Vectors::all()['alphabet'], $sealed->index->alphabet());
        self::assertSame(Vectors::all()['words'], $sealed->index->words());
    }

    #[DataProviderExternal(Vectors::class, 'suiteNames')]
    public function testSealingVectorWordsReproducesTheFile(string $suite): void
    {
        $sealed = SealedIndexReader::open(Vectors::file($suite), Vectors::key());
        $alphabet = Vectors::all()['alphabet'];
        $pos = array_flip($alphabet);
        $words = [];
        foreach (Vectors::all()['words'] as $w) {
            $words[] = array_map(static fn (string $ch): int => $pos[mb_ord($ch, 'UTF-8')], mb_str_split($w, 1, 'UTF-8'));
        }
        $plain = TestSealer::stream($alphabet, $words);
        $file = TestSealer::seal(Vectors::key(), $sealed->suite, $plain, count($words));
        self::assertSame(Vectors::suites()[$suite]['file'], bin2hex($file));
    }

    /** @return iterable<string, array{string, string, list<array{word: string, m: int, a: int}>}> */
    public static function queryCases(): iterable
    {
        foreach (array_keys(Vectors::suites()) as $suite) {
            foreach (Vectors::all()['queries'] as $q) {
                yield $suite . ' ' . $q['query'] => [$suite, $q['query'], $q['top']];
            }
        }
    }

    /** @param list<array{word: string, m: int, a: int}> $top */
    #[DataProvider('queryCases')]
    public function testFullRanking(string $suite, string $query, array $top): void
    {
        $sealed = SealedIndexReader::open(Vectors::file($suite), Vectors::key());
        $got = array_map(
            static fn ($r): array => $r->toArray(),
            $sealed->nearest($query, count(Vectors::all()['words'])),
        );
        self::assertSame($top, $got);
        // A smaller limit is a prefix of the full ranking.
        self::assertSame(array_slice($top, 0, 3), array_map(static fn ($r): array => $r->toArray(), $sealed->nearest($query, 3)));
    }

    /** @return iterable<string, array{array<string, mixed>, string, string}> */
    public static function planeFiles(): iterable
    {
        foreach (Vectors::all()['planes'] as $p) {
            foreach ($p['files'] as $f) {
                yield $p['language'] . ' ' . $f['suite'] => [$p, $f['suite'], $f['file']];
            }
        }
    }

    public function testPlaneLanguagesPublished(): void
    {
        self::assertSame(['ka', 'my', 'fa', 'bo'], array_column(Vectors::all()['planes'], 'language'));
    }

    /**
     * Georgian, Burmese, Persian and Tibetan indexes, for every suite.
     *
     * @param array<string, mixed> $plane
     */
    #[DataProvider('planeFiles')]
    public function testOtherScriptPlane(array $plane, string $suite, string $file): void
    {
        $sealed = SealedIndexReader::open((string) hex2bin($file), Vectors::key());
        self::assertSame($plane['language'], $sealed->language);
        self::assertSame(CipherSuite::fromName($suite), $sealed->suite);
        self::assertSame($plane['alphabet'], $sealed->index->alphabet());
        self::assertSame($plane['words'], $sealed->index->words());
        foreach ($plane['queries'] as $q) {
            $got = array_map(
                static fn ($r): array => $r->toArray(),
                $sealed->nearest($q['query'], count($plane['words'])),
            );
            self::assertSame($q['top'], $got, $q['query']);
        }
    }

    /** @return iterable<string, array{string, int}> */
    public static function everyByte(): iterable
    {
        foreach (array_keys(Vectors::suites()) as $suite) {
            for ($i = 0, $n = strlen(Vectors::file($suite)); $i < $n; $i++) {
                yield $suite . ' byte ' . $i => [$suite, $i];
            }
        }
    }

    #[DataProvider('everyByte')]
    public function testEveryByteFlipIsRefused(string $suite, int $i): void
    {
        $bad = Vectors::file($suite);
        $bad[$i] = chr(ord($bad[$i]) ^ 1);
        $this->expectException(SfiException::class);
        SealedIndexReader::open($bad, Vectors::key());
    }

    #[DataProvider('everyByte')]
    public function testEveryByteSetToFFIsRefused(string $suite, int $i): void
    {
        $bad = Vectors::file($suite);
        $bad[$i] = $bad[$i] === "\xFF" ? "\x00" : "\xFF";
        $this->expectException(SfiException::class);
        SealedIndexReader::open($bad, Vectors::key());
    }

    /** @return iterable<string, array{int}> */
    public static function unknownSuiteIds(): iterable
    {
        foreach ([0, 5, 255] as $id) {
            yield 'suite ' . $id => [$id];
        }
    }

    #[DataProvider('unknownSuiteIds')]
    public function testUnknownSuiteRefused(int $id): void
    {
        $bad = Vectors::file('chacha20');
        $bad[4] = chr($id);
        $this->expectException(SfiException::class);
        $this->expectExceptionMessage('not a sealed index: unknown cipher suite ' . $id);
        SealedIndexReader::open($bad, Vectors::key());
    }

    /** @return iterable<string, array{string, CipherSuite}> */
    public static function relabellings(): iterable
    {
        foreach (array_keys(Vectors::suites()) as $name) {
            foreach (CipherSuite::cases() as $other) {
                if ($other->suiteName() !== $name) {
                    yield "$name as {$other->suiteName()}" => [$name, $other];
                }
            }
        }
    }

    /** Same tag length: the tag fails. Another tag length: the length check fails. */
    #[DataProvider('relabellings')]
    public function testRelabelledSuiteRefused(string $name, CipherSuite $other): void
    {
        $bad = Vectors::file($name);
        $bad[4] = chr($other->value);
        $this->expectExceptionMessage(
            $other->tagBytes() === CipherSuite::fromName($name)->tagBytes()
                ? SfiException::DAMAGED
                : 'not a sealed index: length does not match the header',
        );
        SealedIndexReader::open($bad, Vectors::key());
    }

    public function testTagOfAnotherHashIsRefused(): void
    {
        // An HMAC-SHA512 tag cut to 48 bytes must not pass as HMAC-SHA384.
        $file = Vectors::file('aes-256-ctr-sha384');
        $body = substr($file, 0, -48);
        $key = (string) hex2bin(Vectors::suites()['aes-256-ctr-sha384']['macKey']);
        $forged = $body . substr(hash_hmac('sha512', $body, $key, true), 0, 48);
        $this->expectExceptionMessage(SfiException::DAMAGED);
        SealedIndexReader::open($forged, Vectors::key());
    }

    /** @return iterable<string, array{int}> */
    public static function otherVersions(): iterable
    {
        foreach ([0, 1, 3, 255] as $v) {
            yield 'version ' . $v => [$v];
        }
    }

    #[DataProvider('otherVersions')]
    public function testOtherVersionsRefused(int $version): void
    {
        $bad = Vectors::file('chacha20');
        $bad[3] = chr($version);
        $this->expectException(SfiException::class);
        $this->expectExceptionMessage('not a sealed index: unknown version ' . $version);
        SealedIndexReader::open($bad, Vectors::key());
    }

    public function testUnknownSuiteNameRefused(): void
    {
        $this->expectExceptionMessage('cipher must be one of: aes-256-ctr, chacha20');
        CipherSuite::fromName('rc4');
    }

    /** @return iterable<string, array{string, string}> */
    public static function wrongKeys(): iterable
    {
        foreach (array_keys(Vectors::suites()) as $suite) {
            yield $suite . ' zero key' => [$suite, str_repeat("\0", 32)];
            yield $suite . ' one bit off' => [$suite, "\x06" . str_repeat("\x07", 31)];
            yield $suite . ' last bit off' => [$suite, str_repeat("\x07", 31) . "\x06"];
        }
    }

    #[DataProvider('wrongKeys')]
    public function testWrongKeyRefused(string $suite, string $key): void
    {
        try {
            SealedIndexReader::open(Vectors::file($suite), $key);
            self::fail('opened with a wrong key');
        } catch (SfiException $e) {
            self::assertSame(SfiException::DAMAGED, $e->getMessage());
            self::assertNull($e->reason());
        }
    }

    /** @return iterable<string, array{string, ?string}> */
    public static function keyFileCases(): iterable
    {
        foreach (Vectors::all()['keyFiles'] as $c) {
            yield $c['name'] => [(string) hex2bin($c['file']), $c['key']];
        }
    }

    /** Every reader runs these: ASCII hex in either case decodes; nothing else does. */
    #[DataProvider('keyFileCases')]
    public function testSharedKeyFileCase(string $file, ?string $key): void
    {
        if ($key === null) {
            $this->expectException(SfiException::class);
            KeyFile::parse($file);
            return;
        }
        self::assertSame($key, bin2hex(KeyFile::parse($file)));
    }

    public function testSharedKeyFileCasesArePresent(): void
    {
        self::assertGreaterThanOrEqual(30, count(Vectors::all()['keyFiles']));
    }
}
