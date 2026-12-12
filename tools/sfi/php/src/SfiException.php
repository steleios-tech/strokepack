<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/**
 * Any problem with a key, an index file or a search request.
 *
 * Every failure after the header checks (tag mismatch, or a decrypted stream
 * that does not validate) carries the single public message DAMAGED, so the
 * message is never an oracle (spec §5). For a failure that happened after the
 * tag verified, `reason()` names the rule that failed; it is only reachable by
 * someone who already holds the key, so it leaks nothing to an attacker.
 */
final class SfiException extends \RuntimeException
{
    public const DAMAGED = 'wrong key or damaged index file';

    private function __construct(string $message, private readonly ?string $reason = null)
    {
        parent::__construct($message);
    }

    /** A plain validation failure with its own message (bad input, bad header). */
    public static function invalid(string $message): self
    {
        return new self($message);
    }

    /** A header check failed: the file is not a readable SFI v2 file. */
    public static function notSealedIndex(string $detail): self
    {
        return new self('not a sealed index: ' . $detail);
    }

    /** Tag mismatch or invalid decrypted stream: one message for all. */
    public static function damaged(?string $reason = null): self
    {
        return new self(self::DAMAGED, $reason);
    }

    /** The rule that failed after a verified tag, or null. Diagnostic only. */
    public function reason(): ?string
    {
        return $this->reason;
    }
}
