<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/**
 * AES-256-CTR with HKDF and HMAC over one of two hashes. The value is the id
 * in the file. Ids 1 and 2 belong to format version 2.
 */
enum Suite: int
{
    case Sha384 = 3;
    case Sha512 = 4;

    public function label(): string
    {
        return 'aes-256-ctr-' . $this->hash();
    }

    /** @return 'sha384'|'sha512' */
    public function hash(): string
    {
        return match ($this) {
            self::Sha384 => 'sha384',
            self::Sha512 => 'sha512',
        };
    }

    /**
     * The full HMAC output, never truncated.
     *
     * @return 48|64
     */
    public function tagBytes(): int
    {
        return match ($this) {
            self::Sha384 => 48,
            self::Sha512 => 64,
        };
    }
}
