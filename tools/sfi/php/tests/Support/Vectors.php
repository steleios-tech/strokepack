<?php

declare(strict_types=1);

namespace LangSphere\Sfi\Tests\Support;

/** Loads docs/sfi/vectors.json (TEST KEY ONLY). */
final class Vectors
{
    /** @var array<string, mixed>|null */
    private static ?array $data = null;

    /** @return array<string, mixed> */
    public static function all(): array
    {
        if (self::$data === null) {
            $path = dirname(__DIR__, 5) . '/docs/sfi/vectors.json';
            $json = file_get_contents($path);
            if ($json === false) {
                throw new \RuntimeException('cannot read ' . $path);
            }
            self::$data = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        }
        return self::$data;
    }

    public static function key(): string
    {
        return (string) hex2bin(self::all()['key']);
    }

    public static function nonce(): string
    {
        return (string) hex2bin(self::all()['nonce']);
    }

    /** @return array<string, array<string, mixed>> suite name => suite vectors */
    public static function suites(): array
    {
        $out = [];
        foreach (self::all()['suites'] as $s) {
            $out[$s['name']] = $s;
        }
        return $out;
    }

    public static function file(string $suite): string
    {
        return (string) hex2bin(self::suites()[$suite]['file']);
    }

    /** @return iterable<string, array{string}> data provider: one row per suite */
    public static function suiteNames(): iterable
    {
        foreach (array_keys(self::suites()) as $name) {
            yield $name => [$name];
        }
    }
}
