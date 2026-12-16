<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** Opens a sealed index: header, tag, decryption, then every field. */
final class SealedIndexReader
{
    public const string MAGIC = 'SFI';
    public const int VERSION = 3;
    private const int HEADER_BYTES = 25;
    private const int NONCE_AT = 13;
    public const int MAX_WORDS = 5_000_000;
    public const int MAX_TRITS = 1_000_000_000;
    /** Check a file's size against this before reading it into memory. */
    public const int MAX_FILE_BYTES = self::HEADER_BYTES + self::MAX_TRITS / Trits::PER_BYTE + 64;

    public const int LANGUAGE_COUNT_TRITS = 4;
    public const int LETTER_TRITS = 3;
    public const int ALPHABET_COUNT_TRITS = 11;
    public const int LENGTH_TRITS = 3;

    /** Reads the header without a key. */
    public static function info(string $file): SealedInfo
    {
        if (strlen($file) < self::HEADER_BYTES) {
            throw SfiException::notSealedIndex('too short');
        }
        if (!str_starts_with($file, self::MAGIC)) {
            throw SfiException::notSealedIndex('wrong magic');
        }
        $version = ord($file[3]);
        if ($version !== self::VERSION) {
            throw SfiException::notSealedIndex("unsupported version $version");
        }
        $id = ord($file[4]);
        $suite = Suite::tryFrom($id) ?? throw SfiException::notSealedIndex("unknown cipher suite $id");
        $words = self::uint32($file, 5);
        if ($words < 1 || $words > self::MAX_WORDS) {
            throw SfiException::notSealedIndex('bad word count');
        }
        $trits = self::uint32($file, 9);
        if ($trits > self::MAX_TRITS) {
            throw SfiException::notSealedIndex('stroke stream too long');
        }
        if (strlen($file) !== self::HEADER_BYTES + Trits::packedBytes($trits) + $suite->tagBytes()) {
            throw SfiException::notSealedIndex('length does not match the header');
        }
        return new SealedInfo($suite, $words, $trits);
    }

    /** Checks the header, then the tag, and only then decrypts and validates. */
    public static function open(string $file, #[\SensitiveParameter] string $key): WordIndex
    {
        $info = self::info($file);
        $cipher = new IndexCipher($key, $info->suite);
        $tagBytes = $info->suite->tagBytes();
        if (!$cipher->verify(substr($file, 0, -$tagBytes), substr($file, -$tagBytes))) {
            throw SfiException::wrongKeyOrDamaged();
        }
        $packed = substr($file, self::HEADER_BYTES, -$tagBytes);
        Trits::checkPacked($packed, $info->trits);
        $nonce = substr($file, self::NONCE_AT, IndexCipher::NONCE_BYTES);
        return self::readStream(
            new TritReader($cipher->decrypt($packed, $nonce), $info->trits),
            $info->words,
        );
    }

    private static function uint32(string $data, int $at): int
    {
        return ord($data[$at]) << 24 | ord($data[$at + 1]) << 16 | ord($data[$at + 2]) << 8 | ord($data[$at + 3]);
    }

    /** A good tag proves who wrote the stream, not that it is right. */
    private static function readStream(TritReader $input, int $words): WordIndex
    {
        $languages = self::readLanguages($input);
        $alphabet = self::readAlphabet($input);
        $languageWidth = Trits::widthFor(count($languages));
        $width = Trits::widthFor(count($alphabet));

        // Characters by their digits: a lookup is faster than a number.
        $characters = [];
        foreach ($alphabet as $number => $character) {
            $characters[TritReader::write($number, $width)] = $character;
        }
        $index = new WordIndex(PlaneTable::shared());
        for ($i = 0; $i < $words; $i++) {
            $number = $input->number($languageWidth);
            $length = $input->number(self::LENGTH_TRITS) + 1;
            $language = $languages[$number] ?? throw SfiException::badContents('bad language number');
            if ($length > PlaneTable::MAX_WORD_LENGTH) {
                throw SfiException::badContents('word is too long');
            }
            $digits = $input->digits($length * $width);
            $word = [];
            $at = 0;
            do {
                $word[] = $characters[substr($digits, $at, $width)]
                    ?? throw SfiException::badContents('bad character number');
                $at += $width;
            } while (count($word) < $length);
            $index->add($word, $language);
        }
        if (!$input->finished()) {
            throw SfiException::badContents('strokes left over');
        }
        $index->prepare();
        return $index;
    }

    /** @return non-empty-list<string> */
    private static function readLanguages(TritReader $input): array
    {
        $count = $input->number(self::LANGUAGE_COUNT_TRITS) + 1;
        $languages = [];
        $previous = '';
        do {
            $length = $input->number(1) + 2;
            if ($length > 3) {
                throw SfiException::badContents('bad language code');
            }
            $code = '';
            for ($k = 0; $k < $length; $k++) {
                $letter = $input->number(self::LETTER_TRITS);
                if ($letter > 25) {
                    throw SfiException::badContents('bad language code');
                }
                $code .= chr(ord('a') + $letter);
            }
            if (strcmp($code, $previous) <= 0) {
                throw SfiException::badContents('languages are not in order');
            }
            $languages[] = $previous = $code;
        } while (count($languages) < $count);
        return $languages;
    }

    /** @return non-empty-list<string> */
    private static function readAlphabet(TritReader $input): array
    {
        $count = $input->number(self::ALPHABET_COUNT_TRITS) + 1;
        if ($count > WordIndex::MAX_LETTERS) {
            throw SfiException::badContents('too many characters');
        }
        $alphabet = [];
        $previous = -1;
        do {
            $cp = $input->number(Trits::STROKES);
            // mb_chr refuses surrogates and anything past U+10FFFF.
            $character = $cp > $previous ? mb_chr($cp, 'UTF-8') : false;
            if ($character === false) {
                throw SfiException::badContents('bad character list');
            }
            $alphabet[] = $character;
            $previous = $cp;
        } while (count($alphabet) < $count);
        return $alphabet;
    }
}
