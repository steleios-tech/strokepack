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
    public const TAG_BYTES = 32;
    public const KDF_LABEL = 'lang-sphere/surface-cipher/v2';

    private readonly string $encKey;
    private readonly string $macKey;

    public function __construct(#[\SensitiveParameter] string $key, public readonly CipherSuite $suite = CipherSuite::ChaCha20)
    {
        if (strlen($key) !== self::KEY_BYTES) {
            throw SfiException::invalid('key must be 32 bytes');
        }
        $this->encKey = self::subkey($key, 'enc/' . $suite->suiteName());
        $this->macKey = self::subkey($key, 'mac');
    }

    /** HKDF-SHA256, empty salt, 32-byte output, info = KDF_LABEL/label. */
    private static function subkey(#[\SensitiveParameter] string $key, string $label): string
    {
        return hash_hkdf('sha256', $key, 32, self::KDF_LABEL . '/' . $label, '');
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

    /** Constant-time HMAC-SHA256 check of `$tag` over `$data`. */
    public function verify(string $data, string $tag): bool
    {
        $good = hash_hmac('sha256', $data, $this->macKey, true);
        return strlen($tag) === self::TAG_BYTES && hash_equals($good, $tag);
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
