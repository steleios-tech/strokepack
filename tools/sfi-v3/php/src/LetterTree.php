<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * Words in letter order. Words that start alike are next to each other, so a
 * shared start is counted once, and one with too many mistakes rules out all
 * its words.
 *
 * @internal
 */
final readonly class LetterTree
{
    /** @var list<string> as WordIndex stores them, sorted */
    public array $words;
    /** One byte for each word: how many letters it shares with the one before. */
    public string $shared;

    /** @param list<string> $words */
    public function __construct(array $words)
    {
        sort($words, SORT_STRING); // letters are two bytes, most significant first
        $shared = '';
        $last = '';
        foreach ($words as $word) {
            // Equal bytes give 0. The first byte is the "w" of every word.
            $same = strspn($word ^ $last, "\0");
            $shared .= chr(max(0, $same - 1) >> 1);
            $last = $word;
        }
        $this->words = $words;
        $this->shared = $shared;
    }

    /** The first word from $i on that shares fewer than $letters with the one before. */
    public function after(int $i, int $letters): int
    {
        return $i + strcspn($this->shared, substr(self::COUNTS, 0, $letters), $i);
    }

    private const string COUNTS = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B"
        . "\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17";
}
