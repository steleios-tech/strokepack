<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/**
 * Cipher suites (spec §5). Ids are never reused; unknown ids are refused by
 * `CipherSuite::tryFrom()` returning null.
 */
enum CipherSuite: int
{
    case Aes256Ctr = 1;
    case ChaCha20 = 2;
    case Aes256CtrSha384 = 3;
    case Aes256CtrSha512 = 4;

    /** ChaCha20: RFC 8439 block counter is 32 bits; stop at 2^32 blocks. */
    private const MAX_BLOCKS = 4294967296;

    /** Name used in the HKDF info string. */
    public function suiteName(): string
    {
        return match ($this) {
            self::Aes256Ctr => 'aes-256-ctr',
            self::ChaCha20 => 'chacha20',
            self::Aes256CtrSha384 => 'aes-256-ctr-sha384',
            self::Aes256CtrSha512 => 'aes-256-ctr-sha512',
        };
    }

    /** The hash of HKDF and HMAC, as hash_hkdf()/hash_hmac() name it. */
    public function hash(): string
    {
        return match ($this) {
            self::Aes256Ctr, self::ChaCha20 => 'sha256',
            self::Aes256CtrSha384 => 'sha384',
            self::Aes256CtrSha512 => 'sha512',
        };
    }

    /** Tag length: the full HMAC output, never truncated (also the MAC key length). */
    public function tagBytes(): int
    {
        return match ($this) {
            self::Aes256Ctr, self::ChaCha20 => 32,
            self::Aes256CtrSha384 => 48,
            self::Aes256CtrSha512 => 64,
        };
    }

    /** HKDF label of the MAC key (after KDF_LABEL). */
    public function macLabel(): string
    {
        return match ($this) {
            self::Aes256Ctr, self::ChaCha20 => 'mac',
            self::Aes256CtrSha384, self::Aes256CtrSha512 => 'mac/' . $this->suiteName(),
        };
    }

    /** The keystream cipher's name in openssl. */
    private function opensslName(): string
    {
        return match ($this) {
            self::Aes256Ctr, self::Aes256CtrSha384, self::Aes256CtrSha512 => 'aes-256-ctr',
            self::ChaCha20 => 'chacha20',
        };
    }

    public static function fromName(string $name): self
    {
        foreach (self::cases() as $suite) {
            if ($suite->suiteName() === $name) {
                return $suite;
            }
        }
        $names = implode(', ', array_map(static fn (self $s): string => $s->suiteName(), self::cases()));
        throw SfiException::invalid('cipher must be one of: ' . $names);
    }

    private function blockBytes(): int
    {
        return match ($this) {
            self::Aes256Ctr, self::Aes256CtrSha384, self::Aes256CtrSha512 => 16,
            self::ChaCha20 => 64,
        };
    }

    /**
     * Raw keystream bytes (the encryption of zero bytes) starting at block
     * `$firstBlock`. `$length` must be a whole number of blocks unless this is
     * the last chunk requested.
     */
    public function keystreamBytes(
        #[\SensitiveParameter] string $key,
        string $nonce,
        int $firstBlock,
        int $length,
    ): string {
        if (strlen($key) !== SurfaceCipher::KEY_BYTES) {
            throw SfiException::invalid('key must be 32 bytes');
        }
        if (strlen($nonce) !== SurfaceCipher::NONCE_BYTES) {
            throw SfiException::invalid('nonce must be 12 bytes');
        }
        if ($length < 0 || $firstBlock < 0) {
            throw SfiException::invalid('keystream range must be non-negative');
        }
        if ($length === 0) {
            return '';
        }
        $blocks = intdiv($length + $this->blockBytes() - 1, $this->blockBytes());
        if ($firstBlock + $blocks > self::MAX_BLOCKS) {
            // AES-CTR: the 32-bit counter would wrap into the nonce; ChaCha20:
            // the block counter would overflow. Both are out of spec.
            throw SfiException::invalid('keystream longer than 2^32 blocks');
        }
        $iv = match ($this) {
            // Counter block = nonce || 32-bit big-endian counter.
            self::Aes256Ctr, self::Aes256CtrSha384, self::Aes256CtrSha512 => $nonce . pack('N', $firstBlock),
            // OpenSSL's chacha20 IV: 32-bit little-endian counter || 96-bit nonce.
            self::ChaCha20 => pack('V', $firstBlock) . $nonce,
        };
        $out = openssl_encrypt(
            str_repeat("\0", $length),
            $this->opensslName(),
            $key,
            OPENSSL_RAW_DATA,
            $iv,
        );
        if (!is_string($out) || strlen($out) !== $length) {
            throw SfiException::invalid('cipher ' . $this->opensslName() . ' is not available in openssl');
        }
        return $out;
    }

    /** Bytes per chunk for streaming keystream generation (a whole number of blocks for both suites). */
    public static function chunkBytes(): int
    {
        return 65536;
    }

    public function blocksPerChunk(): int
    {
        return intdiv(self::chunkBytes(), $this->blockBytes());
    }
}
