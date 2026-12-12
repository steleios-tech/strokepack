<?php

declare(strict_types=1);

namespace LangSphere\Sfi\Tests;

use LangSphere\Sfi\KeyFile;
use LangSphere\Sfi\Sfi;
use LangSphere\Sfi\SfiException;
use LangSphere\Sfi\Tests\Support\Vectors;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class KeyFileTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function goodKeyFiles(): iterable
    {
        $hex = str_repeat('07', 32);
        yield 'bare' => [$hex];
        yield 'LF' => [$hex . "\n"];
        yield 'CRLF' => [$hex . "\r\n"];
    }

    #[DataProvider('goodKeyFiles')]
    public function testAccepted(string $text): void
    {
        self::assertSame(Vectors::key(), Sfi::parseKeyFile($text));
    }

    public function testUpperAndMixedCaseHex(): void
    {
        $key = KeyFile::parse(str_repeat('aB', 32));
        self::assertSame(str_repeat("\xAB", 32), $key);
    }

    /** @return iterable<string, array{string}> */
    public static function badKeyFiles(): iterable
    {
        $hex = str_repeat('07', 32);
        yield 'empty' => [''];
        yield 'only newline' => ["\n"];
        yield '62 hex' => [str_repeat('07', 31)];
        yield '63 hex' => [substr($hex, 0, 63)];
        yield '65 hex' => [$hex . '0'];
        yield '66 hex' => [$hex . '07'];
        yield 'non-hex' => [str_repeat('zz', 32)];
        yield 'one non-hex char' => [substr($hex, 0, 63) . 'g'];
        yield 'two LF' => [$hex . "\n\n"];
        yield 'CR only' => [$hex . "\r"];
        yield 'LF CR' => [$hex . "\n\r"];
        yield 'leading space' => [' ' . $hex];
        yield 'trailing space' => [$hex . ' '];
        yield 'leading LF' => ["\n" . $hex];
        yield '0x prefix' => ['0x' . $hex];
        yield 'NUL byte' => [$hex . "\0"];
        yield 'BOM' => ["\xEF\xBB\xBF" . $hex];
        yield 'over 128 bytes' => [$hex . $hex . "\n"];
        yield 'huge' => [str_repeat('0', 10_000)];
    }

    #[DataProvider('badKeyFiles')]
    public function testRefused(string $text): void
    {
        try {
            KeyFile::parse($text);
            self::fail('accepted a bad key file');
        } catch (SfiException $e) {
            self::assertSame('key file must hold 64 hex characters', $e->getMessage());
        }
    }

    public function testReadFromDisk(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'sfi');
        self::assertIsString($path);
        try {
            file_put_contents($path, str_repeat('07', 32) . "\r\n");
            self::assertSame(Vectors::key(), KeyFile::read($path));
            file_put_contents($path, str_repeat('07', 200));
            $this->expectException(SfiException::class);
            KeyFile::read($path);
        } finally {
            unlink($path);
        }
    }

    public function testMissingFileRefused(): void
    {
        $this->expectExceptionMessage('key file cannot be read');
        KeyFile::read(__DIR__ . '/does-not-exist.key');
    }
}
