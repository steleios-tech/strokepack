<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** The command line of bin/sfi. */
final readonly class Command
{
    private const string USAGE = <<<'TEXT'
        usage (INDEX_KEY_FILE names the key file):
          php bin/sfi build <out.sfi> <words.txt> [language] [--sha512]
                                      one word per line, or word<TAB>language
          php bin/sfi search <in.sfi> <word> [language] [limit]
          php bin/sfi typed <in.sfi> <word> [language] [limit]
                                      finds mistyped words
          php bin/sfi info <in.sfi>            needs no key

        TEXT;

    /**
     * @param resource $out
     * @param resource $err
     */
    public function __construct(private ?string $keyPath, private mixed $out, private mixed $err) {}

    /**
     * @param list<string> $args
     * @return int the exit code: 1 for an error, 2 for wrong usage
     */
    public function run(array $args): int
    {
        $suite = Suite::Sha384;
        if (($args[0] ?? '') === 'build' && end($args) === '--sha512') {
            $suite = Suite::Sha512;
            array_pop($args);
        }
        $count = count($args);
        $mode = $args[0] ?? '';
        try {
            if ($mode === 'build' && ($count === 3 || $count === 4)) {
                $this->build($args[1], $args[2], $args[3] ?? 'en', $suite);
            } elseif (($mode === 'search' || $mode === 'typed') && $count >= 3 && $count <= 5) {
                $this->search($mode === 'typed', $args[1], $args[2], $args[3] ?? 'en', $args[4] ?? '10');
            } elseif ($mode === 'info' && $count === 2) {
                $this->info($args[1]);
            } else {
                fwrite($this->err, self::USAGE);
                return 2;
            }
        } catch (SfiException $e) {
            fwrite($this->err, "error: {$e->getMessage()}\n");
            return 1;
        }
        return 0;
    }

    private function key(): string
    {
        if ($this->keyPath === null || $this->keyPath === '') {
            throw SfiException::invalidArgument('set INDEX_KEY_FILE to the key file');
        }
        return KeyFile::parse(self::read($this->keyPath, KeyFile::MAX_BYTES));
    }

    private function build(string $path, string $list, string $language, Suite $suite): void
    {
        // The cheap checks first: a wrong setup should fail before the slow work.
        if (!str_ends_with($path, '.sfi')) {
            throw SfiException::invalidArgument('index files must end in .sfi');
        }
        $key = $this->key();
        $words = WordList::parse(self::read($list, WordList::MAX_BYTES), $language);
        $file = SealedIndexWriter::seal(WordIndex::build($words->entries), $key, $suite);
        self::replace($path, $file);
        if ($words->tooLong > 0) {
            fwrite($this->err, "warning: left out $words->tooLong words of over 24 characters\n");
        }
        $this->printInfo($file);
    }

    /**
     * Writes a new file beside the target, flushes it to disk and renames it
     * into place, so a crash leaves the old file or the new one, never half.
     */
    private static function replace(string $path, string $data): void
    {
        $temporary = "$path.tmp-" . bin2hex(random_bytes(8));
        $failed = SfiException::invalidArgument('cannot write the file');
        if (str_contains($path, '://') || str_contains($path, "\0")) {
            throw $failed;
        }
        $old = umask(0o077); // only its owner can read the new file
        $file = @fopen($temporary, 'x');
        umask($old);
        if ($file === false) {
            throw $failed;
        }
        $written = fwrite($file, $data) === strlen($data) && fsync($file);
        $written = fclose($file) && $written;
        if (!$written || is_dir($path) || !@rename($temporary, $path)) {
            unlink($temporary);
            throw $failed;
        }
    }

    private function search(bool $typed, string $path, string $word, string $language, string $limit): void
    {
        if (preg_match('/\A[0-9]{1,4}\z/', $limit) !== 1) {
            throw SfiException::invalidArgument('limit must be 1-1000');
        }
        $key = $this->key();
        $index = SealedIndexReader::open(self::read($path, SealedIndexReader::MAX_FILE_BYTES), $key);
        if ($typed) {
            foreach ($index->searchTyped($word, $language, (int) $limit) as $m) {
                fwrite($this->out, "$m->mistakes\t$m->word\t$m->language\n");
            }
            return;
        }
        foreach ($index->search($word, $language, (int) $limit) as $m) {
            fprintf($this->out, "%.4F\t%s\t%s\n", $m->cosine, $m->word, $m->language);
        }
    }

    private function info(string $path): void
    {
        $this->printInfo(self::read($path, SealedIndexReader::MAX_FILE_BYTES));
    }

    private function printInfo(string $file): void
    {
        $info = SealedIndexReader::info($file);
        fwrite($this->out, json_encode([
            'suite' => $info->suite->label(),
            'words' => $info->words,
            'trits' => $info->trits,
            'bytes' => strlen($file),
        ], JSON_THROW_ON_ERROR) . "\n");
    }

    /**
     * Reads only local files, and stops at $limit bytes.
     *
     * @param int<1, max> $limit
     */
    private static function read(string $path, int $limit): string
    {
        // is_file() is also true for phar: and similar paths, so refuse them.
        if (str_contains($path, '://') || !is_file($path) || !is_readable($path)) {
            throw SfiException::invalidArgument('cannot read the file');
        }
        $data = file_get_contents($path, length: $limit + 1);
        if ($data === false) {
            throw SfiException::invalidArgument('cannot read the file');
        }
        if (strlen($data) > $limit) {
            throw SfiException::invalidArgument('file is too large');
        }
        return $data;
    }
}
