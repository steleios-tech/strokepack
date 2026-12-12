<?php

declare(strict_types=1);

namespace LangSphere\Sfi;

/** The language plane: Unicode general category Letter, Mark or Number (spec §1). */
final class LanguagePlane
{
    private function __construct()
    {
    }

    public static function contains(int $codePoint): bool
    {
        if ($codePoint < 0 || $codePoint > 0x10FFFF || ($codePoint >= 0xD800 && $codePoint <= 0xDFFF)) {
            return false;
        }
        $char = mb_chr($codePoint, 'UTF-8');
        if ($char === false) {
            return false;
        }
        return preg_match('/\A[\p{L}\p{M}\p{N}]\z/u', $char) === 1;
    }
}
