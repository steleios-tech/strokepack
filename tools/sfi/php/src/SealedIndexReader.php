<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/**
 * Opens an SFI v2 file in memory (spec §2-§5): header bounds first, then the
 * tag in constant time, then decryption, then full validation of the stream.
 */
final class SealedIndexReader
{
    public const MAGIC = 'SFI';
    public const VERSION = 2;
    public const MAX_WORDS = 5_000_000;
    public const MAX_TRITS = 5 + FlatIndex::MAX_ALPHABET * Trits::STROKES
        + self::MAX_WORDS * (3 + FlatIndex::MAX_WORD_LENGTH * 5);

    private function __construct()
    {
    }

    /** Reads and opens a file from disk, refusing anything larger than a maximal index. */
    public static function openFile(string $path, #[\SensitiveParameter] string $key): SealedIndex
    {
        if (!is_file($path) || !is_readable($path)) {
            throw SfiException::invalid('index file cannot be read');
        }
        $max = 6 + 3 + 8 + SurfaceCipher::NONCE_BYTES + intdiv(self::MAX_TRITS + 4, 5) + SurfaceCipher::TAG_BYTES;
        $size = filesize($path);
        if ($size === false || $size > $max) {
            throw SfiException::notSealedIndex('length does not match the header');
        }
        $data = file_get_contents($path, false, null, 0, $max + 1);
        if ($data === false) {
            throw SfiException::invalid('index file cannot be read');
        }
        return self::open($data, $key);
    }

    public static function open(string $data, #[\SensitiveParameter] string $key): SealedIndex
    {
        if (strlen($key) !== SurfaceCipher::KEY_BYTES) {
            throw SfiException::invalid('key must be 32 bytes');
        }

        // --- Header bounds (visible without the key) ---
        $len = strlen($data);
        if ($len < 6 || substr($data, 0, 3) !== self::MAGIC) {
            throw SfiException::notSealedIndex('wrong magic');
        }
        $version = ord($data[3]);
        if ($version !== self::VERSION) {
            throw SfiException::notSealedIndex('unknown version ' . $version);
        }
        $suite = CipherSuite::tryFrom(ord($data[4]));
        if ($suite === null) {
            throw SfiException::notSealedIndex('unknown cipher suite ' . ord($data[4]));
        }
        $langLen = ord($data[5]);
        if ($langLen !== 2 && $langLen !== 3) {
            throw SfiException::notSealedIndex('bad language');
        }
        $header = 6 + $langLen + 8 + SurfaceCipher::NONCE_BYTES;
        if ($len < $header + SurfaceCipher::TAG_BYTES) {
            throw SfiException::notSealedIndex('too short');
        }
        $language = substr($data, 6, $langLen);
        if (preg_match('/\A[a-z]{2,3}\z/', $language) !== 1) {
            throw SfiException::notSealedIndex('bad language');
        }
        $at = 6 + $langLen;
        /** @var array{1: int, 2: int} $counts */
        $counts = unpack('N2', $data, $at);
        [1 => $wordCount, 2 => $tritCount] = $counts;
        if ($wordCount < 1 || $wordCount > self::MAX_WORDS) {
            throw SfiException::notSealedIndex('bad word count');
        }
        if ($tritCount > self::MAX_TRITS) {
            throw SfiException::notSealedIndex('stroke stream too long');
        }
        if ($len !== $header + intdiv($tritCount + 4, 5) + SurfaceCipher::TAG_BYTES) {
            throw SfiException::notSealedIndex('length does not match the header');
        }
        $nonce = substr($data, $at + 8, SurfaceCipher::NONCE_BYTES);

        // --- Tag, in constant time, before any decryption ---
        $cipher = new SurfaceCipher($key, $suite);
        if (!$cipher->verify(substr($data, 0, -SurfaceCipher::TAG_BYTES), substr($data, -SurfaceCipher::TAG_BYTES))) {
            throw SfiException::damaged();
        }

        // --- Decrypt and validate; every failure reports the same message ---
        try {
            $packed = substr($data, $header, -SurfaceCipher::TAG_BYTES);
            $plain = $cipher->decrypt(Trits::unpack($packed, $tritCount), $nonce);
            $index = self::parseStream($plain, $wordCount);
        } catch (SfiException $e) {
            throw SfiException::damaged($e->reason() ?? $e->getMessage());
        }
        return new SealedIndex($index, $language, $suite);
    }

    /** Validates a decrypted stroke stream in full (spec §3). */
    private static function parseStream(string $plain, int $wordCount): FlatIndex
    {
        $reader = new TritReader($plain);
        $size = $reader->read(5) + 1;
        $alphabet = [];
        $prev = -1;
        for ($i = 0; $i < $size; $i++) {
            $cp = $reader->read(Trits::STROKES);
            if ($cp <= $prev) {
                throw SfiException::invalid('alphabet must be sorted with no repeats');
            }
            if (!LanguagePlane::contains($cp)) {
                throw SfiException::invalid('alphabet character not on the language plane');
            }
            $alphabet[] = $prev = $cp;
        }
        $maxPos = $size - 1;
        $words = [];
        $seen = [];
        for ($i = 0; $i < $wordCount; $i++) {
            $n = $reader->read(3) + 1;
            if ($n > FlatIndex::MAX_WORD_LENGTH) {
                throw SfiException::invalid('word longer than 24');
            }
            $w = '';
            for ($k = 0; $k < $n; $k++) {
                $p = $reader->read(5);
                if ($p > $maxPos) {
                    throw SfiException::invalid('alphabet position beyond the alphabet');
                }
                $w .= chr($p);
            }
            // Prefix keeps numeric-looking keys from being cast to int.
            if (isset($seen['w' . $w])) {
                throw SfiException::invalid('repeated word');
            }
            $seen['w' . $w] = true;
            $words[] = $w;
        }
        if (!$reader->atEnd()) {
            throw SfiException::invalid('index stream has trailing strokes');
        }
        unset($seen);
        return new FlatIndex($alphabet, $words);
    }
}
