<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/**
 * Sub-keys, keystream trits, tag check and decryption (spec §5).
 * Keys never appear in var_dump/print_r output or in stack traces.
 */
final class SurfaceCipher
{
    public const KEY_BYTES = 32;
    public const NONCE_BYTES = 12;
    /** The longest tag of any suite (HMAC-SHA512). */
    public const MAX_TAG_BYTES = 64;
    public const KDF_LABEL = 'lang-sphere/surface-cipher/v2';

    private readonly string $encKey;
    private readonly string $macKey;

    public function __construct(#[\SensitiveParameter] string $key, public readonly CipherSuite $suite = CipherSuite::Aes256CtrSha384)
    {
        if (strlen($key) !== self::KEY_BYTES) {
            throw SfiException::invalid('key must be 32 bytes');
        }
        $this->encKey = self::subkey($key, $suite->hash(), 'enc/' . $suite->suiteName(), self::KEY_BYTES);
        $this->macKey = self::subkey($key, $suite->hash(), $suite->macLabel(), $suite->tagBytes());
    }

    /** HKDF with the suite's hash, empty salt, info = KDF_LABEL/label. */
    private static function subkey(#[\SensitiveParameter] string $key, string $hash, string $label, int $length): string
    {
        return hash_hkdf($hash, $key, $length, self::KDF_LABEL . '/' . $label, '');
    }

    /** The derived encryption key (needed for conformance tests). Never log it. */
    public function encKey(): string
    {
        return $this->encKey;
    }

    /** The derived MAC key (needed for conformance tests). Never log it. */
    public function macKey(): string
    {
        return $this->macKey;
    }

    /**
     * The first `$count` keystream trits: raw keystream bytes in order, every
     * byte >= 243 skipped (rejection sampling), 5 trits per remaining byte.
     */
    public function keystream(string $nonce, int $count): string
    {
        if (strlen($nonce) !== self::NONCE_BYTES) {
            throw SfiException::invalid('nonce must be 12 bytes');
        }
        if ($count < 0) {
            throw SfiException::invalid('trit count must be non-negative');
        }
        $needBytes = intdiv($count + 4, 5);
        $accepted = '';
        $block = 0;
        while (strlen($accepted) < $needBytes) {
            $raw = $this->suite->keystreamBytes($this->encKey, $nonce, $block, CipherSuite::chunkBytes());
            $block += $this->suite->blocksPerChunk();
            // Keep only bytes 0-242, in order (no /u: byte semantics).
            $accepted .= (string) preg_replace('/[\xF3-\xFF]/', '', $raw);
        }
        return substr(Trits::expand(substr($accepted, 0, $needBytes)), 0, $count);
    }

    /** HMAC tag over `$data` with the suite's hash (`tagBytes()` long). */
    public function tag(string $data): string
    {
        return hash_hmac($this->suite->hash(), $data, $this->macKey, true);
    }

    /** Constant-time check of the full tag of the suite over `$data`. */
    public function verify(string $data, string $tag): bool
    {
        return strlen($tag) === $this->suite->tagBytes() && hash_equals($this->tag($data), $tag);
    }

    /** p[i] = (c[i] - k[i]) mod 3. */
    public function decrypt(string $trits, string $nonce): string
    {
        $k = $this->keystream($nonce, strlen($trits));
        return self::combine($trits, $k, false);
    }

    /** c[i] = (p[i] + k[i]) mod 3. */
    public function encrypt(string $trits, string $nonce): string
    {
        $k = $this->keystream($nonce, strlen($trits));
        return self::combine($trits, $k, true);
    }

    private static function combine(string $a, string $k, bool $add): string
    {
        $n = strlen($a);
        if (strspn($a, "\0\1\2") !== $n) {
            throw SfiException::invalid('not a trit stream');
        }
        // Lookup on the pair (a, k) encoded as one byte a*3+k: 9 entries.
        static $sub = null, $plus = null;
        if ($sub === null) {
            $sub = $plus = [];
            for ($x = 0; $x < 3; $x++) {
                for ($y = 0; $y < 3; $y++) {
                    $sub[chr($x * 3 + $y)] = chr(($x - $y + 3) % 3);
                    $plus[chr($x * 3 + $y)] = chr(($x + $y) % 3);
                }
            }
        }
        $pairs = '';
        for ($i = 0; $i < $n; $i++) {
            $pairs .= chr(ord($a[$i]) * 3 + ord($k[$i]));
        }
        return strtr($pairs, $add ? $plus : $sub);
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['suite' => $this->suite->suiteName(), 'encKey' => '[redacted]', 'macKey' => '[redacted]'];
    }

    public function __serialize(): array
    {
        throw new \LogicException('SurfaceCipher holds key material and cannot be serialized');
    }
}
