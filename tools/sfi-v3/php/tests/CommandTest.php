<?php

declare(strict_types=1);

namespace Strokepack\Sfi\Tests;

use PHPUnit\Framework\TestCase;
use Strokepack\Sfi\Command;

final class CommandTest extends TestCase
{
    /** @var list<string> */
    private array $files = [];

    protected function tearDown(): void
    {
        array_map(unlink(...), $this->files);
    }

    private function write(string $content): string
    {
        $path = tempnam(sys_get_temp_dir(), 'sfi');
        self::assertIsString($path);
        file_put_contents($path, $content);
        return $this->files[] = $path;
    }

    public function testBuild(): void
    {
        $dir = sys_get_temp_dir() . '/sfi-' . bin2hex(random_bytes(8));
        mkdir("$dir/folder.sfi/inside", 0o700, true);
        $secret = str_repeat('ab', 32);
        $save = static function (string $name, string $text) use ($dir): string {
            file_put_contents("$dir/$name", $text);
            return "$dir/$name";
        };
        $key = $save('key', "$secret\n");
        $words = $save('words.txt', "chat\tfr\nchat\r\nchar\n\nशांति\n🚀\n");
        $file = "$dir/a.sfi";
        $run = static function (?string $key, string ...$args): array {
            $out = fopen('php://memory', 'w+');
            $err = fopen('php://memory', 'w+');
            $code = (new Command($key, $out, $err))->run(array_values($args));
            rewind($out);
            rewind($err);
            return [$code, (string) stream_get_contents($out), (string) stream_get_contents($err)];
        };
        try {
            foreach ([['aes-256-ctr-sha384'], ['aes-256-ctr-sha512', '--sha512']] as $c) {
                [$code, $out, $err] = $run($key, 'build', $file, $words, ...array_slice($c, 1));
                self::assertSame([0, ''], [$code, $err]);
                self::assertStringStartsWith("{\"suite\":\"$c[0]\",\"words\":5,", $out);
                $found = $run($key, 'search', $file, 'chat', 'fr', '3')[1];
                self::assertSame("1.0000\tchat\tfr\n1.0000\tchat\ten\n0.9808\tchar\ten\n", $found);
                $found = $run($key, 'typed', $file, 'chta', 'fr', '3');
                self::assertSame([0, "1\tchat\tfr\n1\tchat\ten\n2\tchar\ten\n", ''], $found);
            }
            $long = $save('long.txt', str_repeat('a', 24) . "\n" . str_repeat('a', 25) . "\n");
            [$code, $out, $err] = $run($key, 'build', "$dir/long.sfi", $long);
            self::assertSame(0, $code);
            self::assertStringContainsString('"words":1,', $out);
            self::assertStringContainsString('left out 1 words', $err);

            // A failed build keeps the old file and leaves nothing behind.
            $before = file_get_contents($file);
            $bad = $save('bad.txt', "fine\n\nnot fine\n");
            foreach ([
                [$key, [$file, $bad], 1, 'word list line 3: '],
                [$key, [$file, $save('empty.txt', "\n")], 1, 'at least one word'],
                [$key, [$file, "$dir/none.txt"], 1, 'cannot read'],
                [$key, [$words, $words], 1, 'end in .sfi'],
                [$key, [$file, $words, 'xx'], 1, 'unknown language'],
                [null, [$file, $words], 1, 'INDEX_KEY_FILE'],
                [$key, ["$dir/folder.sfi", $words], 1, 'cannot write'],
                [$key, ["$dir/none/a.sfi", $words], 1, 'cannot write'],
                [$key, ['php://output/a.sfi', $words], 1, 'cannot write'],
                [$key, [$file], 2, 'usage'],
                [$key, [$file, '--sha512'], 2, 'usage'],
            ] as [$with, $args, $want, $text]) {
                [$code, $out, $err] = $run($with, 'build', ...$args);
                self::assertSame([$want, ''], [$code, $out], $err);
                self::assertStringContainsString($text, $err);
                self::assertStringNotContainsString($secret, $err);
            }
            self::assertSame($before, file_get_contents($file));
            self::assertSame([], glob("$dir/*.tmp-*"));
        } finally {
            array_map(unlink(...), array_filter(glob("$dir/*") ?: [], is_file(...)));
            rmdir("$dir/folder.sfi/inside");
            rmdir("$dir/folder.sfi");
            rmdir($dir);
        }
    }

    public function testCommandLine(): void
    {
        $v = VectorsTest::load('search-vectors.json');
        $file = $this->write((string) hex2bin($v['hex']));
        $key = $this->write($v['key']);
        $short = $this->write(substr($v['key'], 1));
        $big = $this->write(str_repeat('0', 129));
        $cases = [
            [['search', $file, '和', 'en', '1'], $key, 0, "1.0000\t和\ten\n"],
            [['search', $file, 'chat'], $key, 0, "1.0000\tchat\ten\n"],
            [['info', $file], null, 0, '"suite":"aes-256-ctr-sha384"'],
            [['search', $file, 'a'], null, 1, 'INDEX_KEY_FILE'],
            [['search', $file, 'a'], '', 1, 'INDEX_KEY_FILE'],
            [['search', $file, 'a'], $short, 1, '64 hex'],
            [['search', $file, 'a'], $big, 1, 'too large'],
            [['search', $file, 'a'], "$key.none", 1, 'cannot read'],
            [['search', 'php://stdin', 'a'], $key, 1, 'cannot read'],
            [['search', sys_get_temp_dir(), 'a'], $key, 1, 'cannot read'],
            [['search', $file, 'a', 'en', 'x'], $key, 1, 'limit'],
            [['search', $file, 'a', 'en', '0'], $key, 1, 'limit'],
            [['search', $file, 'a b'], $key, 1, 'unsupported character'],
            [['info', $key], null, 1, 'not a sealed index'],
            [[], $key, 2, 'usage'],
            [['info'], $key, 2, 'usage'],
            [['search', $file, 'a', 'en', '1', 'more'], $key, 2, 'usage'],
            [['typed', $file, 'chat'], $key, 0, "0\tchat\ten\n"],
            [['typed', $file, 'a'], null, 1, 'INDEX_KEY_FILE'],
            [['typed', $file, 'a', 'en', '0'], $key, 1, 'limit'],
            [['typed', $file, 'a b'], $key, 1, 'unsupported character'],
            [['typed', $file], $key, 2, 'usage'],
            [['typed', $file, 'a', 'en', '1', 'more'], $key, 2, 'usage'],
        ];
        foreach ($cases as [$args, $keyPath, $code, $want]) {
            $out = fopen('php://memory', 'w+');
            $err = fopen('php://memory', 'w+');
            self::assertSame($code, (new Command($keyPath, $out, $err))->run($args), implode(' ', $args));
            $errors = (string) stream_get_contents($err, offset: 0);
            $text = $code === 0 ? (string) stream_get_contents($out, offset: 0) : $errors;
            self::assertStringContainsString($want, $text);
            self::assertStringNotContainsString(substr($v['key'], 1), $errors);
        }
    }
}
