<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/** Convenience entry points mirroring the Python reader's functions. */
final class Sfi
{
    private function __construct()
    {
    }

    /** 64 hex characters, optionally followed by one line ending, to a 32-byte key. */
    public static function parseKeyFile(#[\SensitiveParameter] string $text): string
    {
        return KeyFile::parse($text);
    }

    /** Header checks, then the tag (constant time), then decrypt and validate in memory. */
    public static function openIndex(string $data, #[\SensitiveParameter] string $key): SealedIndex
    {
        return SealedIndexReader::open($data, $key);
    }
}
