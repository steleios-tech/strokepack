<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** Writes a sealed index, as docs/index-format.md describes it. */
final class SealedIndexWriter
{
    /**
     * The bytes of an .sfi file. Each call takes a new random nonce from the
     * operating system, so two files never look alike.
     */
    public static function seal(
        WordIndex $index,
        #[\SensitiveParameter]
        string $key,
        Suite $suite = Suite::Sha384,
    ): string {
        return self::sealWithNonce($index, $key, $suite, random_bytes(IndexCipher::NONCE_BYTES));
    }

    /**
     * Must never be given the same nonce twice with one key. Only tests pin it.
     *
     * @internal
     */
    public static function sealWithNonce(
        WordIndex $index,
        #[\SensitiveParameter]
        string $key,
        Suite $suite,
        string $nonce,
    ): string {
        $cipher = new IndexCipher($key, $suite);
        if (count($index) === 0) {
            throw SfiException::invalidArgument('an index needs at least one word');
        }
        $digits = self::stream($index);
        if (strlen($digits) > SealedIndexReader::MAX_TRITS) {
            throw SfiException::invalidArgument('the index is too large to seal');
        }
        $file = SealedIndexReader::MAGIC
            . pack('CCNN', SealedIndexReader::VERSION, $suite->value, count($index), strlen($digits))
            . $nonce
            . $cipher->encrypt($digits, $nonce);
        return $file . $cipher->tag($file);
    }

    /** Every field of the plain stroke stream, as the digits 0, 1 and 2. */
    private static function stream(WordIndex $index): string
    {
        $characters = $index->characters();
        $alphabet = array_unique($characters);
        sort($alphabet);
        $languages = [];
        foreach ($index->stored() as $language) {
            $languages[$language] = true;
        }
        ksort($languages, SORT_STRING);
        $languages = array_keys($languages);

        $out = self::digits(count($languages) - 1, SealedIndexReader::LANGUAGE_COUNT_TRITS);
        foreach ($languages as $code) {
            $out .= self::digits(strlen($code) - 2, 1);
            foreach (str_split($code) as $letter) {
                $out .= self::digits(ord($letter) - ord('a'), SealedIndexReader::LETTER_TRITS);
            }
        }
        $out .= self::digits(count($alphabet) - 1, SealedIndexReader::ALPHABET_COUNT_TRITS);
        foreach ($alphabet as $cp) {
            $out .= self::digits($cp, Trits::STROKES);
        }

        $width = Trits::widthFor(count($alphabet));
        $numbers = array_flip($alphabet);
        $letters = array_map(static fn(int $cp): string => self::digits($numbers[$cp], $width), $characters);
        $starts = []; // by language, then by length
        foreach ($languages as $i => $code) {
            $language = self::digits($i, Trits::widthFor(count($languages)));
            for ($length = 1; $length <= PlaneTable::MAX_WORD_LENGTH; $length++) {
                $starts[$code][$length] = $language . self::digits($length - 1, SealedIndexReader::LENGTH_TRITS);
            }
        }
        foreach ($index->stored() as $word => $language) {
            $bytes = strlen($word);
            $out .= $starts[$language][$bytes >> 1];
            for ($at = 1; $at < $bytes; $at += 2) {
                $out .= $letters[ord($word[$at]) << 8 | ord($word[$at + 1])];
            }
        }
        return $out;
    }

    /** A number as exactly $width digits, most significant first. */
    private static function digits(int $value, int $width): string
    {
        return $width === 0 ? '' : str_pad(base_convert((string) $value, 10, 3), $width, '0', STR_PAD_LEFT);
    }
}
