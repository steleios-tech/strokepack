<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** The words of a list: UTF-8 text, one word per line or word<TAB>language. */
final readonly class WordList
{
    /** Check a word list's size against this before reading it into memory. */
    public const int MAX_BYTES = 512 * 1024 * 1024;

    /** @param list<Entry> $entries */
    private function __construct(
        public array $entries,
        /** How many words were left out because they have over 24 characters. */
        public int $tooLong,
    ) {}

    /**
     * $language is for lines that name none. Empty lines are ignored. Any other
     * bad line is refused with its number.
     */
    public static function parse(string $text, string $language = 'en'): self
    {
        if (!mb_check_encoding($text, 'UTF-8')) {
            throw SfiException::invalidArgument('word list is not valid UTF-8');
        }
        if (str_starts_with($text, "\u{FEFF}")) {
            $text = substr($text, strlen("\u{FEFF}"));
        }
        $table = PlaneTable::shared();
        $entries = [];
        $tooLong = 0;
        $end = strlen($text);
        for ($number = 1, $at = 0; $at < $end; $number++) {
            $stop = strpos($text, "\n", $at);
            $stop = $stop === false ? $end : $stop;
            $line = substr($text, $at, $stop - $at);
            $at = $stop + 1;
            if (str_ends_with($line, "\r")) {
                $line = substr($line, 0, -1);
            }
            if ($line === '') {
                continue;
            }
            $fields = explode("\t", $line);
            if (mb_strlen($fields[0], 'UTF-8') > PlaneTable::MAX_WORD_LENGTH) {
                $tooLong++;
                continue;
            }
            $entry = new Entry($fields[0], $fields[1] ?? $language);
            try {
                if (count($fields) > 2) {
                    throw SfiException::invalidArgument('too many tabs');
                }
                $table->locate($entry->word, $entry->language);
            } catch (SfiException $e) {
                throw SfiException::invalidArgument("word list line $number: {$e->getMessage()}");
            }
            $entries[] = $entry;
        }
        return new self($entries, $tooLong);
    }
}
