<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/**
 * An opened word list: a sorted alphabet of code points and words stored as
 * strings of alphabet positions (one byte per character, positions < 243).
 * Search uses the exact integer ranking of spec §6.
 */
final class FlatIndex
{
    public const MAX_WORD_LENGTH = 24;
    public const MAX_ALPHABET = 243;
    public const MAX_LIMIT = 1000;

    /** @var list<list<int>> strokes per alphabet position */
    private readonly array $strokes;

    /**
     * @param list<int>    $alphabet code points, strictly ascending
     * @param list<string> $words    each a string of alphabet-position bytes
     */
    public function __construct(private readonly array $alphabet, private readonly array $words)
    {
        $size = count($alphabet);
        if ($size < 1 || $size > self::MAX_ALPHABET || !array_is_list($alphabet) || !array_is_list($words)) {
            throw SfiException::invalid('alphabet must hold 1-243 characters');
        }
        $prev = -1;
        foreach ($alphabet as $cp) {
            if (!is_int($cp) || $cp <= $prev || !LanguagePlane::contains($cp)) {
                throw SfiException::invalid('alphabet must be sorted language-plane code points');
            }
            $prev = $cp;
        }
        $maxPos = chr($size - 1);
        foreach ($words as $w) {
            $n = is_string($w) ? strlen($w) : 0;
            if ($n < 1 || $n > self::MAX_WORD_LENGTH) {
                throw SfiException::invalid('word must be 1-24 characters');
            }
            for ($i = 0; $i < $n; $i++) {
                if ($w[$i] > $maxPos) {
                    throw SfiException::invalid('alphabet position beyond the alphabet');
                }
            }
        }
        if (count(array_flip($words)) !== count($words)) {
            throw SfiException::invalid('repeated word');
        }
        $this->strokes = array_map(Trits::strokes(...), $alphabet);
    }

    /** @return list<int> */
    public function alphabet(): array
    {
        return $this->alphabet;
    }

    public function count(): int
    {
        return count($this->words);
    }

    /** The i-th word as UTF-8. */
    public function word(int $i): string
    {
        if (!isset($this->words[$i])) {
            throw SfiException::invalid('word index out of range');
        }
        $out = '';
        $w = $this->words[$i];
        for ($k = 0, $n = strlen($w); $k < $n; $k++) {
            $out .= mb_chr($this->alphabet[ord($w[$k])], 'UTF-8');
        }
        return $out;
    }

    /** @return list<string> all words as UTF-8, in file order */
    public function words(): array
    {
        $out = [];
        foreach (array_keys($this->words) as $i) {
            $out[] = $this->word($i);
        }
        return $out;
    }

    /** Decides 0 <= x + y·√2 exactly. */
    public static function nonnegSqrt2(int $x, int $y): bool
    {
        if ($x >= 0) {
            return $y >= 0 || 2 * $y * $y <= $x * $x;
        }
        return $y > 0 && $x * $x <= 2 * $y * $y;
    }

    /** True when (m1, a1, |w1| = l1) ranks at least as high as (m2, a2, l2). */
    public static function atLeast(int $m1, int $a1, int $l1, int $m2, int $a2, int $l2): bool
    {
        return self::nonnegSqrt2(
            (4 * $m1 * $m1 + 2 * $a1 * $a1) * $l2 - (4 * $m2 * $m2 + 2 * $a2 * $a2) * $l1,
            4 * $m1 * $a1 * $l2 - 4 * $m2 * $a2 * $l1,
        );
    }

    /**
     * The `$limit` nearest words to `$query`, best first; exact ties in code
     * point order (a prefix first).
     *
     * @return list<SearchMatch>
     */
    public function nearest(string $query, int $limit = 10): array
    {
        if ($limit < 1 || $limit > self::MAX_LIMIT) {
            throw SfiException::invalid('limit must be 1-1000');
        }
        $q = self::codePoints($query);
        if ($q === null || count($q) < 1 || count($q) > self::MAX_WORD_LENGTH) {
            throw SfiException::invalid('query must be 1-24 letters, marks or digits');
        }
        foreach ($q as $cp) {
            if (!LanguagePlane::contains($cp)) {
                throw SfiException::invalid('query must be 1-24 letters, marks or digits');
            }
        }

        // rows[k][pos] = [m, a] between query char k and alphabet char pos.
        $rows = [];
        foreach ($q as $k => $cp) {
            $qd = Trits::strokes($cp);
            $row = [];
            foreach ($this->strokes as $pos => $ad) {
                $m = 0;
                $a = 0;
                for ($s = 0; $s < Trits::STROKES; $s++) {
                    if ($qd[$s] === $ad[$s]) {
                        $m++;
                    } elseif ($qd[$s] === 1 || $ad[$s] === 1) {
                        $a++;
                    }
                }
                $row[$pos] = [$m, $a];
            }
            $rows[$k] = $row;
        }

        $qLen = count($q);
        $scored = [];
        foreach ($this->words as $i => $w) {
            $len = strlen($w);
            $m = 0;
            $a = 0;
            for ($k = 0, $n = min($len, $qLen); $k < $n; $k++) {
                [$dm, $da] = $rows[$k][ord($w[$k])];
                $m += $dm;
                $a += $da;
            }
            $scored[] = [$m, $a, $len, $i];
        }

        $words = $this->words;
        usort($scored, static function (array $x, array $y) use ($words): int {
            $xy = self::atLeast($x[0], $x[1], $x[2], $y[0], $y[1], $y[2]);
            $yx = self::atLeast($y[0], $y[1], $y[2], $x[0], $x[1], $x[2]);
            if ($xy && $yx) {
                // Exact tie: positions compare like code points (sorted alphabet);
                // strcmp puts a prefix first.
                return strcmp($words[$x[3]], $words[$y[3]]) <=> 0;
            }
            return $xy ? -1 : 1;
        });

        $out = [];
        foreach (array_slice($scored, 0, $limit) as [$m, $a, , $i]) {
            $out[] = new SearchMatch($this->word($i), $m, $a);
        }
        return $out;
    }

    /** @return list<int>|null code points of valid UTF-8, else null */
    private static function codePoints(string $s): ?array
    {
        if ($s === '' || strlen($s) > 4 * self::MAX_WORD_LENGTH || !mb_check_encoding($s, 'UTF-8')) {
            return $s === '' ? [] : null;
        }
        $out = [];
        foreach (mb_str_split($s, 1, 'UTF-8') as $ch) {
            $out[] = mb_ord($ch, 'UTF-8');
        }
        return $out;
    }
}
