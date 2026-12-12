<?php

declare(strict_types=1);

namespace LangSphere\Sfi\Tests\Support;

use LangSphere\Sfi\CipherSuite;
use LangSphere\Sfi\SurfaceCipher;
use LangSphere\Sfi\Trits;

/**
 * Test-only writer: seals arbitrary (possibly invalid) stroke streams with a
 * valid tag, so the reader's post-decryption validation can be exercised.
 */
final class TestSealer
{
    /**
     * Plain stroke stream for an alphabet and words given as position lists.
     *
     * @param list<int>       $alphabet
     * @param list<list<int>> $words
     */
    public static function stream(array $alphabet, array $words): string
    {
        $t = Trits::encode(count($alphabet) - 1, 5);
        foreach ($alphabet as $cp) {
            $t .= Trits::encode($cp, Trits::STROKES);
        }
        foreach ($words as $w) {
            $t .= Trits::encode(count($w) - 1, 3);
            foreach ($w as $p) {
                $t .= Trits::encode($p, 5);
            }
        }
        return $t;
    }

    public static function header(CipherSuite $suite, string $lang, int $words, int $trits, string $nonce): string
    {
        return 'SFI' . chr(2) . chr($suite->value) . chr(strlen($lang)) . $lang
            . pack('NN', $words, $trits) . $nonce;
    }

    /** Encrypts `$plain` and seals it; `$tamper` may change the packed ciphertext before tagging. */
    public static function seal(
        string $key,
        CipherSuite $suite,
        string $plain,
        int $words,
        string $lang = 'en',
        ?string $nonce = null,
        ?callable $tamper = null,
    ): string {
        $nonce ??= Vectors::nonce();
        $cipher = new SurfaceCipher($key, $suite);
        $packed = Trits::pack($cipher->encrypt($plain, $nonce));
        if ($tamper !== null) {
            $packed = $tamper($packed);
        }
        $body = self::header($suite, $lang, $words, strlen($plain), $nonce) . $packed;
        return $body . hash_hmac('sha256', $body, $cipher->macKey(), true);
    }
}
