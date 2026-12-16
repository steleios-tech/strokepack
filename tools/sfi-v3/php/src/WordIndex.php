<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * A word index and its search.
 *
 * @implements \IteratorAggregate<int, Entry>
 */
final class WordIndex implements \Countable, \IteratorAggregate
{
    /** Distinct (plane, character) pairs in one index: positions are 16-bit. */
    public const int MAX_LETTERS = 65_536;
    public const int MAX_RESULTS = 1_000;

    /** @var list<array{string, string}> character and plane */
    private array $letters = [];
    /**
     * In file order, word => language. A word is "w", so that PHP never takes
     * it for a number, then a 16-bit position in $letters for each character.
     *
     * @var array<string, string>
     */
    private array $words = [];

    /** @var array<array-key, CharInfo> by character */
    private array $infos = [];
    /** @var array<string, array<array-key, string>> positions by word context, then character */
    private array $positions = [];
    /** @var array<string, string> positions by character and plane */
    private array $known = [];

    /** @var ?list<Block> null until prepare() */
    private ?array $blocks = null;

    /** An empty index. build() and SealedIndexReader fill it. */
    public function __construct(private readonly PlaneTable $table) {}

    /**
     * An index ready to search, or to seal with SealedIndexWriter. A word given
     * again is kept once. Two entries are the same word if their characters are
     * on the same planes; the first one wins. The words are stored in the order
     * that makes searches fastest.
     *
     * @param iterable<Entry> $entries
     */
    public static function build(iterable $entries): self
    {
        $index = new self(PlaneTable::shared());
        $number = 0;
        foreach ($entries as $entry) {
            try {
                $letters = $index->table->locate($entry->word, $entry->language);
            } catch (SfiException $e) {
                throw SfiException::invalidArgument("entry $number: {$e->getMessage()}");
            }
            $number++;
            $word = 'w';
            foreach ($letters as $letter) {
                $word .= $index->letter($letter) ?? throw SfiException::invalidArgument(
                    'an index holds at most 65,536 different characters',
                );
            }
            $index->words[$word] ??= $entry->language;
            if (count($index->words) > SealedIndexReader::MAX_WORDS) {
                throw SfiException::invalidArgument('an index holds at most 5,000,000 words');
            }
        }
        if ($index->words === []) {
            throw SfiException::invalidArgument('an index needs at least one word');
        }
        $index->sortWords();
        $index->prepare();
        return $index;
    }

    /** Puts similar words side by side. Ties keep their order. */
    private function sortWords(): void
    {
        $characters = $this->characters();
        $uses = array_fill_keys($characters, 0);
        foreach ($this->words as $word => $_) {
            for ($at = 1, $end = strlen($word); $at < $end; $at += 2) {
                $uses[$characters[ord($word[$at]) << 8 | ord($word[$at + 1])]]++;
            }
        }
        $steps = WordOrder::coordinates($uses);
        $known = [];
        $keys = [];
        foreach ($this->words as $word => $_) {
            $length = strlen($word) >> 1;
            $start = [];
            $id = $length;
            for ($k = 0, $at = 1; $k < min($length, WordOrder::CHARACTERS); $k++, $at += 2) {
                $start[] = $step = $steps[$characters[ord($word[$at]) << 8 | ord($word[$at + 1])]];
                $id = $id << 5 | $step; // a step is at most 16
            }
            $keys[$word] = $known[$id] ??= WordOrder::key($start, $length);
        }
        asort($keys, SORT_NUMERIC); // keeps ties in their order
        foreach ($keys as $word => $_) {
            $keys[$word] = $this->words[$word];
        }
        $this->words = $keys;
    }

    /**
     * Makes the blocks a search needs. Call it after the last add().
     *
     * @internal
     */
    public function prepare(): void
    {
        $this->blocks = [];
        foreach (array_chunk(array_keys($this->words), Block::SIZE) as $words) {
            $this->blocks[] = new Block($words);
        }
    }

    /**
     * Adds a word of 1 to 24 characters.
     *
     * @internal
     * @param non-empty-list<string> $characters
     */
    public function add(array $characters, string $language): void
    {
        if (!$this->table->hasLanguage($language)) {
            throw SfiException::badContents('unknown language');
        }
        $marks = [];
        foreach ($characters as $character) {
            $info = $this->infos[$character] ??= $this->table->info($character)
                ?? throw SfiException::badContents('unsupported character');
            if ($info->mark !== '-') {
                $marks[] = $info->mark;
            }
        }
        $rules = PlaneTable::resolve($language, $marks);
        $context = implode(' ', $rules);
        $word = 'w';
        foreach ($characters as $character) {
            $word .= $this->positions[$context][$character] ??= $this->position($character, $rules);
        }
        if (isset($this->words[$word])) {
            throw SfiException::badContents('repeats a word');
        }
        $this->words[$word] = $language;
        $this->blocks = null;
    }

    /** @param array<string, string> $rules */
    private function position(string $character, array $rules): string
    {
        $plane = $this->infos[$character]->plane;
        return $this->letter([$character, $rules[$plane] ?? $plane])
            ?? throw SfiException::badContents('too many characters');
    }

    /**
     * The position of a character and plane, or null if it is one too many.
     *
     * @param array{string, string} $letter
     */
    private function letter(array $letter): ?string
    {
        $name = implode(' ', $letter);
        if (!isset($this->known[$name])) {
            if (count($this->letters) === self::MAX_LETTERS) {
                return null;
            }
            $this->known[$name] = pack('n', count($this->letters));
            $this->letters[] = $letter;
        }
        return $this->known[$name];
    }

    /**
     * The code point at each letter's position.
     *
     * @internal
     * @return list<int>
     */
    public function characters(): array
    {
        return array_map(static fn(array $letter): int => mb_ord($letter[0], 'UTF-8'), $this->letters);
    }

    /**
     * Words as they are stored, each with its language.
     *
     * @internal
     * @return array<string, string>
     */
    public function stored(): array
    {
        return $this->words;
    }

    public function count(): int
    {
        return count($this->words);
    }

    /** Every word in file order. */
    public function getIterator(): \Generator
    {
        foreach ($this->words as $word => $language) {
            yield new Entry($this->text($word), $language);
        }
    }

    /**
     * The $limit (1-1000) words most similar to $word, best first, in the
     * order docs/index-format.md defines.
     *
     * @return list<SearchMatch>
     */
    public function search(string $word, string $language, int $limit = 10): array
    {
        return $this->searchCounted($word, $language, $limit)[0];
    }

    /**
     * search(), and how many words it had to score.
     *
     * @internal
     * @return array{list<SearchMatch>, int}
     */
    public function searchCounted(string $word, string $language, int $limit): array
    {
        if ($limit < 1 || $limit > self::MAX_RESULTS) {
            throw SfiException::invalidArgument('limit must be 1-1000');
        }
        $query = $this->table->locate($word, $language);
        $characters = $this->characters();
        $rows = [];
        foreach ($query as [$character]) {
            $rows[] = Score::row(mb_ord($character, 'UTF-8'), $characters);
        }

        $best = new BestWords($limit);
        $scored = 0;
        foreach ($this->blocksBestFirst($rows) as [$bound, $block]) {
            if ($best->beats($bound)) {
                break; // the blocks come best first, so no later one can do better
            }
            $scored += count($block->words);
            $best->add(self::scores($block->words, $rows));
        }

        $matches = [];
        $scores = $best->sorted();
        for ($i = 0; $i < count($scores) && count($matches) < $limit;) {
            $ties = [];
            $first = $scores[$i][0];
            for (; $i < count($scores) && Score::bestFirst($first, $scores[$i][0]) === 0; $i++) {
                [$score, $words] = $scores[$i];
                foreach ($words as $found) {
                    $ties[] = [$this->offPlane($found, $query), $this->text($found), $this->words[$found], $score];
                }
            }
            // Comparing UTF-8 byte by byte gives code point order.
            usort($ties, static fn(array $a, array $b): int => $a[0] <=> $b[0]
                ?: strcmp($a[1], $b[1])
                ?: strcmp($a[2], $b[2]));
            foreach (array_slice($ties, 0, $limit - count($matches)) as [, $text, $own, $score]) {
                $cosine = $score->cosine(count($query));
                $matches[] = new SearchMatch($text, $own, $score->equal, $score->near, $cosine);
            }
        }
        return [$matches, $scored];
    }

    /**
     * @param list<list<int>> $rows
     * @return list<array{Score, Block}>
     */
    private function blocksBestFirst(array $rows): array
    {
        if ($this->blocks === null) {
            $this->prepare();
        }
        $weights = array_map(static fn(array $row): array => array_map(Score::weight(...), $row), $rows);
        $blocks = [];
        foreach ($this->blocks ?? [] as $block) {
            $blocks[] = [$block->bound($weights), $block];
        }
        usort($blocks, static fn(array $a, array $b): int => Score::bestFirst($a[0], $b[0]));
        return $blocks;
    }

    /**
     * Words by score: the packed stroke counts times 32, plus the length.
     *
     * @param list<string> $words
     * @param list<list<int>> $rows
     * @return array<int, non-empty-list<string>>
     */
    private static function scores(array $words, array $rows): array
    {
        $groups = [];
        foreach ($words as $word) {
            $length = strlen($word) >> 1;
            $total = 0;
            $at = 1;
            foreach ($rows as $k => $row) {
                if ($k === $length) {
                    break;
                }
                $total += $row[ord($word[$at]) << 8 | ord($word[$at + 1])];
                $at += 2;
            }
            $groups[$total << 5 | $length][] = $word;
        }
        return $groups;
    }

    /** @return list<array{string, string}> */
    private function lettersOf(string $word): array
    {
        $letters = [];
        for ($at = 1; $at < strlen($word); $at += 2) {
            $letters[] = $this->letters[ord($word[$at]) << 8 | ord($word[$at + 1])];
        }
        return $letters;
    }

    private function text(string $word): string
    {
        return implode('', array_column($this->lettersOf($word), 0));
    }

    /**
     * Lined-up characters on another plane than the query's.
     *
     * @param list<array{string, string}> $query
     */
    private function offPlane(string $word, array $query): int
    {
        $off = 0;
        foreach ($this->lettersOf($word) as $k => [, $plane]) {
            if (isset($query[$k]) && $query[$k][1] !== $plane) {
                $off++;
            }
        }
        return $off;
    }
}
