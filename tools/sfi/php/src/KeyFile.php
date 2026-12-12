<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/** Key files: exactly 64 hex characters, optionally followed by "\n" or "\r\n" (spec §5). */
final class KeyFile
{
    public const MAX_BYTES = 128;

    private function __construct()
    {
    }

    /** Decodes a key file's contents to the 32-byte master key. */
    public static function parse(#[\SensitiveParameter] string $text): string
    {
        if (strlen($text) > self::MAX_BYTES) {
            throw SfiException::invalid('key file must hold 64 hex characters');
        }
        if (str_ends_with($text, "\r\n")) {
            $text = substr($text, 0, -2);
        } elseif (str_ends_with($text, "\n")) {
            $text = substr($text, 0, -1);
        }
        // \z, not $: $ would also match before a trailing newline.
        if (preg_match('/\A[0-9a-fA-F]{64}\z/', $text) !== 1) {
            throw SfiException::invalid('key file must hold 64 hex characters');
        }
        $key = hex2bin($text);
        if ($key === false || strlen($key) !== SurfaceCipher::KEY_BYTES) {
            throw SfiException::invalid('key file must hold 64 hex characters');
        }
        return $key;
    }

    /** Reads and parses a key file from disk without ever echoing its content. */
    public static function read(string $path): string
    {
        if (!is_file($path) || !is_readable($path)) {
            throw SfiException::invalid('key file cannot be read');
        }
        $size = filesize($path);
        if ($size === false || $size > self::MAX_BYTES) {
            throw SfiException::invalid('key file must hold 64 hex characters');
        }
        $text = file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
        if ($text === false) {
            throw SfiException::invalid('key file cannot be read');
        }
        return self::parse($text);
    }
}
