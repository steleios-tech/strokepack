<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

final class KeyFile
{
    public const int MAX_BYTES = 128;

    /** Exactly 64 ASCII hex characters, then at most one line ending. */
    public static function parse(#[\SensitiveParameter] string $data): string
    {
        // \z, because $ would also match before a last newline.
        if (
            strlen($data) > self::MAX_BYTES
            || preg_match('/\A([0-9a-fA-F]{64})(?:\r?\n)?\z/', $data, $match) !== 1
        ) {
            throw SfiException::keyFile();
        }
        $key = hex2bin($match[1]);
        return $key === false ? throw SfiException::keyFile() : $key;
    }
}
