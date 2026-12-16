<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** Every refusal. The message never holds key material. */
final class SfiException extends \RuntimeException
{
    private function __construct(public readonly Problem $problem, string $message)
    {
        parent::__construct($message);
    }

    public static function keyFile(): self
    {
        return new self(Problem::KeyFile, 'key file must hold 64 hex characters');
    }

    public static function notSealedIndex(string $reason): self
    {
        return new self(Problem::NotSealedIndex, "not a sealed index: $reason");
    }

    public static function wrongKeyOrDamaged(): self
    {
        return new self(Problem::WrongKeyOrDamaged, 'wrong key or damaged index file');
    }

    public static function badContents(string $reason): self
    {
        return new self(Problem::BadContents, "index file: $reason");
    }

    public static function invalidArgument(string $reason): self
    {
        return new self(Problem::InvalidArgument, $reason);
    }
}
