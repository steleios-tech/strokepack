<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * Which plane each character is on, from the shared table planes.txt. PHP's
 * own Unicode data is not used: its version depends on the PCRE and ICU
 * versions, and then two readers could disagree.
 */
final class PlaneTable
{
    public const int MAX_WORD_LENGTH = 24;
    private const array RULES = ['*latin', '*han', '*arabic', '*cyrillic'];
    private const array MARKS = ['-', 'ja', 'ur', 'fa', 'uk'];

    private static ?self $shared = null;

    /** @var array<string, true> */
    private array $languages = [];
    /** @var list<array{int, int, CharInfo}> first and last code point, ascending */
    private array $ranges = [];
    /** @var array<array-key, CharInfo> characters already looked up */
    private array $found = [];

    public function __construct(string $text)
    {
        $lines = explode("\n", rtrim($text, "\n"));
        $lines = array_values(array_filter($lines, static fn(string $l): bool => !str_starts_with($l, '#')));
        $names = explode(' ', array_shift($lines) ?? '');
        if (array_shift($names) !== 'languages' || $lines === []) {
            throw new \UnexpectedValueException('broken plane table');
        }
        $this->languages = array_fill_keys($names, true);
        $previous = -1;
        foreach ($lines as $line) {
            $ok = preg_match('/\A([0-9a-f]{1,6}) ([0-9a-f]{1,6}) (\*?[a-z]+) (\S+)\z/', $line, $f) === 1;
            [$first, $last] = $ok ? [intval($f[1], 16), intval($f[2], 16)] : [0, -1];
            if (
                !$ok || $first <= $previous || $last < $first
                || ($f[3][0] === '*' && !in_array($f[3], self::RULES, true))
                || !in_array($f[4], self::MARKS, true)
            ) {
                throw new \UnexpectedValueException('broken plane table');
            }
            $this->ranges[] = [$first, $last, new CharInfo($f[3], $f[4])];
            $previous = $last;
        }
    }

    /** The table every reader uses; read once. */
    public static function shared(): self
    {
        if (self::$shared === null) {
            $text = file_get_contents(__DIR__ . '/../planes.txt');
            self::$shared = new self($text === false ? '' : $text);
        }
        return self::$shared;
    }

    public function hasLanguage(string $code): bool
    {
        return isset($this->languages[$code]);
    }

    /** Null for a character that no word may hold. */
    public function info(string $character): ?CharInfo
    {
        $info = $this->found[$character] ?? $this->find($character);
        if ($info !== null) {
            $this->found[$character] = $info;
        }
        return $info;
    }

    private function find(string $character): ?CharInfo
    {
        $cp = mb_ord($character, 'UTF-8');
        $low = 0;
        $high = count($this->ranges) - 1;
        while ($low <= $high) {
            $middle = intdiv($low + $high, 2);
            [$first, $last, $info] = $this->ranges[$middle];
            if ($cp < $first) {
                $high = $middle - 1;
            } elseif ($cp > $last) {
                $low = $middle + 1;
            } else {
                return $info;
            }
        }
        return null;
    }

    /**
     * The plane each rule stands for, in a word with these marks.
     *
     * @param list<string> $marks
     * @return array<string, string>
     */
    public static function resolve(string $language, array $marks): array
    {
        $has = static fn(string $mark): bool => in_array($mark, $marks, true);
        return [
            '*latin' => $language,
            '*han' => $has('ja') ? 'ja' : 'zh',
            '*arabic' => $has('ur') ? 'ur' : ($has('fa') ? 'fa' : 'ar'),
            '*cyrillic' => $has('uk') ? 'uk' : 'ru',
        ];
    }

    /**
     * A query's characters, each with its plane. $language is the word's own,
     * for its Latin letters and digits.
     *
     * @return list<array{string, string}> character and plane
     */
    public function locate(string $word, string $language): array
    {
        if (!$this->hasLanguage($language)) {
            throw SfiException::invalidArgument('unknown language');
        }
        // Splitting broken UTF-8 could give "?", which is a valid character.
        if (!mb_check_encoding($word, 'UTF-8')) {
            throw SfiException::invalidArgument('word is not valid UTF-8');
        }
        $characters = mb_str_split($word, 1, 'UTF-8');
        if ($characters === [] || count($characters) > self::MAX_WORD_LENGTH) {
            throw SfiException::invalidArgument('word must be 1-24 characters long');
        }
        $infos = [];
        foreach ($characters as $character) {
            $infos[] = $this->info($character) ?? throw SfiException::invalidArgument(
                'unsupported character in word: no whitespace, controls or unassigned code points',
            );
        }
        $rules = self::resolve($language, array_map(static fn(CharInfo $i): string => $i->mark, $infos));
        return array_map(
            static fn(string $c, CharInfo $i): array => [$c, $rules[$i->plane] ?? $i->plane],
            $characters,
            $infos,
        );
    }
}
