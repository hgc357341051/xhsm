<?php

declare(strict_types=1);

/**
 * Shared thin helper for xhsm 1.3.2+ — bootstrap import once, reuse opaque handles.
 * Not a Packagist SDK. Framework examples require this file.
 *
 * Do **not** cache handles keyed by key hex (hex would linger as array keys in
 * long-lived workers). Prefer passing handles; material bootstrap uses a fingerprint.
 *
 * Default bootstrap encoding is **BASE64** (Base64 of raw key bytes → Encoding::BINARY).
 * Prod with `xhsm.allow_hex_keys=0`: use BASE64 or BINARY — not HEX.
 * Pass `format`/`fmt` in sign/verify opts without also injecting `sig`/`wire`.
 * One-shot HEX→BINARY migration (needs allow_hex_keys=1 once):
 *   $bin = $sk->export(Xhsm\Encoding::BINARY);
 *   // file_put_contents('sk.bin', $bin)  OR  base64_encode($bin) into env
 */
final class XhsmCrypto
{
    private static ?\Xhsm\Sm2PrivateKey $sk = null;
    private static ?string $skFp = null;
    private static ?\Xhsm\Sm2PublicKey $pk = null;
    private static ?string $pkFp = null;

    /**
     * Import (or reuse) a private key.
     *
     * @param string $material HEX text, raw BINARY bytes, or Base64 of raw bytes
     * @param string $encoding HEX | BINARY | BASE64 (BASE64 → Encoding::BINARY import)
     */
    public static function privateKey(
        string $material,
        string $encoding = 'BASE64'
    ): \Xhsm\Sm2PrivateKey {
        $enc = strtoupper($encoding);
        $fp = hash('sha256', $enc . "\0" . $material);
        if (self::$sk === null || self::$skFp !== $fp) {
            self::$sk = self::importSm2Sk($material, $enc);
            self::$skFp = $fp;
        }
        return self::$sk;
    }

    /**
     * Import (or reuse) a public key.
     *
     * @param string $material HEX text, raw BINARY bytes, or Base64 of raw bytes
     * @param string $encoding HEX | BINARY | BASE64
     */
    public static function publicKey(
        string $material,
        string $encoding = 'BASE64'
    ): \Xhsm\Sm2PublicKey {
        $enc = strtoupper($encoding);
        $fp = hash('sha256', $enc . "\0" . $material);
        if (self::$pk === null || self::$pkFp !== $fp) {
            self::$pk = self::importSm2Pk($material, $enc);
            self::$pkFp = $fp;
        }
        return self::$pk;
    }

    /**
     * @param string|\Xhsm\Sm2PrivateKey $sk material (bootstrap) or opaque handle
     * @param array<string,mixed> $opts
     * @param string $encoding used only when $sk is a string
     */
    public static function sign(
        string|\Xhsm\Sm2PrivateKey $sk,
        string $body,
        array $opts = [],
        string $encoding = 'BASE64'
    ): string {
        $key = $sk instanceof \Xhsm\Sm2PrivateKey ? $sk : self::privateKey($sk, $encoding);
        return $key->sign($body, self::withSignDefaults($opts));
    }

    /**
     * @param string|\Xhsm\Sm2PublicKey $pk material (bootstrap) or opaque handle
     * @param array<string,mixed> $opts
     * @param string $encoding used only when $pk is a string
     */
    public static function verify(
        string|\Xhsm\Sm2PublicKey $pk,
        string $body,
        string $sig,
        array $opts = [],
        string $encoding = 'BASE64'
    ): bool {
        $key = $pk instanceof \Xhsm\Sm2PublicKey ? $pk : self::publicKey($pk, $encoding);
        return $key->verify($body, $sig, self::withSignDefaults($opts));
    }

    /**
     * Merge DER×HEX defaults only when caller did not pick legacy format/fmt
     * (mixing format with sig/wire is rejected by the extension).
     *
     * @param array<string,mixed> $opts
     * @return array<string,mixed>
     */
    private static function withSignDefaults(array $opts): array
    {
        if (array_key_exists('format', $opts) || array_key_exists('fmt', $opts)) {
            return $opts;
        }
        return $opts + [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ];
    }

    /** One-shot: HEX material → BINARY bytes (for file / Base64 env). Requires allow_hex_keys=1. */
    public static function hexSkToBinary(string $skHex): string
    {
        return \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $skHex)
            ->export(\Xhsm\Encoding::BINARY);
    }

    public static function hexPkToBinary(string $pkHex): string
    {
        return \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $pkHex)
            ->export(\Xhsm\Encoding::BINARY);
    }

    public static function hexSm4ToBinary(string $keyHex): string
    {
        return \Xhsm\Sm4Key::import(\Xhsm\Encoding::HEX, $keyHex)
            ->export(\Xhsm\Encoding::BINARY);
    }

    private static function importSm2Sk(string $material, string $encoding): \Xhsm\Sm2PrivateKey
    {
        return match ($encoding) {
            'HEX' => \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $material),
            'BINARY' => \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::BINARY, $material),
            'BASE64' => \Xhsm\Sm2PrivateKey::import(
                \Xhsm\Encoding::BINARY,
                self::b64($material)
            ),
            default => throw new \InvalidArgumentException(
                'encoding must be HEX, BINARY, or BASE64'
            ),
        };
    }

    private static function importSm2Pk(string $material, string $encoding): \Xhsm\Sm2PublicKey
    {
        return match ($encoding) {
            'HEX' => \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $material),
            'BINARY' => \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::BINARY, $material),
            'BASE64' => \Xhsm\Sm2PublicKey::import(
                \Xhsm\Encoding::BINARY,
                self::b64($material)
            ),
            default => throw new \InvalidArgumentException(
                'encoding must be HEX, BINARY, or BASE64'
            ),
        };
    }

    private static function b64(string $material): string
    {
        $raw = base64_decode($material, true);
        if ($raw === false || $raw === '') {
            throw new \InvalidArgumentException('invalid Base64 key material');
        }
        return $raw;
    }
}
