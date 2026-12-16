<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** The two sub-keys of one master key and one suite. */
final class IndexCipher
{
    public const int KEY_BYTES = 32;
    public const int NONCE_BYTES = 12;
    private const string KDF_LABEL = 'strokepack/index/v3';
    private const int AES_BLOCK = 16;
    private const int CHUNK = 65_536;

    private readonly string $encKey;
    private readonly string $macKey;

    public function __construct(
        #[\SensitiveParameter]
        string $key,
        private readonly Suite $suite,
    ) {
        if (strlen($key) !== self::KEY_BYTES) {
            throw SfiException::invalidArgument('key must be 32 bytes');
        }
        $this->encKey = self::derive($key, $suite, 'enc', self::KEY_BYTES);
        $this->macKey = self::derive($key, $suite, 'mac', $suite->tagBytes());
    }

    /** @param int<1, max> $length */
    private static function derive(
        #[\SensitiveParameter]
        string $key,
        Suite $suite,
        string $purpose,
        int $length,
    ): string {
        return hash_hkdf($suite->hash(), $key, $length, self::KDF_LABEL . "/$purpose/" . $suite->label());
    }

    /** Checks a full-length tag in constant time. */
    public function verify(string $data, string $tag): bool
    {
        return hash_equals($this->tag($data), $tag);
    }

    public function tag(string $data): string
    {
        return hash_hmac($this->suite->hash(), $data, $this->macKey, true);
    }

    /**
     * Strokes, as the digits 0, 1 and 2, to packed secret strokes. A nonce must
     * never be used twice with one key.
     */
    public function encrypt(string $digits, string $nonce): string
    {
        $secret = $this->keystream($nonce);
        $secrets = Trits::expansion("\x00\x04\x08");
        $sums = [];
        for ($p = 0; $p < 3; $p++) {
            for ($k = 0; $k < 3; $k++) {
                $sums[chr(ord('0') + $p | $k * 4)] = (string) (($p + $k) % 3);
            }
        }
        $pack = Trits::packing();
        $padding = Trits::packedBytes(strlen($digits)) * Trits::PER_BYTE - strlen($digits);
        $digits .= str_repeat('0', $padding);
        $buffer = '';
        $out = '';
        for ($at = 0, $end = strlen($digits); $at < $end; $at += $size * Trits::PER_BYTE) {
            $chunk = substr($digits, $at, self::CHUNK * Trits::PER_BYTE);
            $size = intdiv(strlen($chunk), Trits::PER_BYTE);
            while (strlen($buffer) < $size) {
                $buffer .= $secret->current();
                $secret->next();
            }
            // One byte per stroke: the digit in the low bits, the secret in bits 2-3.
            $pairs = $chunk | strtr(substr($buffer, 0, $size), $secrets);
            $buffer = substr($buffer, $size);
            foreach (str_split(strtr($pairs, $sums), Trits::PER_BYTE) as $group) {
                $out .= $pack[$group];
            }
        }
        if ($padding > 0) {
            $last = ord($out[-1]); // padding stays 0
            $out[-1] = chr($last - $last % 3 ** $padding);
        }
        return $out;
    }

    /**
     * The plain strokes as the digits 0, 1 and 2, block by block, so that the
     * whole stream is never in memory. Call it only after verify().
     *
     * @return \Generator<int, string>
     */
    public function decrypt(string $packed, string $nonce): \Generator
    {
        $secret = $this->keystream($nonce);
        $strokes = Trits::expansion("\x00\x04\x08");
        $secrets = Trits::expansion("\x00\x01\x02");
        $digits = [];
        for ($c = 0; $c < 3; $c++) {
            for ($k = 0; $k < 3; $k++) {
                $digits[chr($c * 4 + $k)] = (string) (($c + 3 - $k) % 3);
            }
        }
        $buffer = '';
        for ($at = 0, $end = strlen($packed); $at < $end; $at += self::CHUNK) {
            $chunk = substr($packed, $at, self::CHUNK);
            $size = strlen($chunk);
            while (strlen($buffer) < $size) {
                $buffer .= $secret->current();
                $secret->next();
            }
            // One byte per stroke: the stroke in bits 2-3, the secret in bits 0-1.
            $pairs = strtr($chunk, $strokes) | strtr(substr($buffer, 0, $size), $secrets);
            $buffer = substr($buffer, $size);
            yield strtr($pairs, $digits);
        }
    }

    /**
     * Packed secret strokes without end. Skipping bytes of 243 and above keeps
     * every stroke uniform.
     *
     * @return \Generator<int, string>
     */
    private function keystream(string $nonce): \Generator
    {
        if (strlen($nonce) !== self::NONCE_BYTES) {
            throw SfiException::invalidArgument('nonce must be 12 bytes');
        }
        $zeros = str_repeat("\0", self::CHUNK);
        // The longest stream needs about 2^24 blocks, so 32 bits never overflow.
        for ($block = 0;; $block += intdiv(self::CHUNK, self::AES_BLOCK)) {
            $bytes = openssl_encrypt(
                $zeros,
                'aes-256-ctr',
                $this->encKey,
                OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
                $nonce . pack('N', $block),
            );
            $kept = $bytes === false ? null : preg_replace('/[\xF3-\xFF]+/', '', $bytes);
            yield $kept ?? throw new \LogicException('AES-256-CTR is not available');
        }
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['suite' => $this->suite->label(), 'keys' => '[redacted]'];
    }

    public function __serialize(): never
    {
        throw new \LogicException('an IndexCipher holds keys and cannot be serialized');
    }
}
