<?php

declare(strict_types=1);

/**
 * Shared thin helper for xhsm 1.2+ — bootstrap import once, reuse opaque handles.
 * Not a Packagist SDK. Framework examples require this file.
 *
 * Do **not** cache handles keyed by key hex (hex would linger as array keys in
 * long-lived workers). Prefer passing handles; hex bootstrap uses a fingerprint.
 */
final class XhsmCrypto
{
    private static ?\Xhsm\Sm2PrivateKey $sk = null;
    private static ?string $skFp = null;
    private static ?\Xhsm\Sm2PublicKey $pk = null;
    private static ?string $pkFp = null;

    /** Import (or reuse) a private key. Hex is not retained as a cache key. */
    public static function privateKey(string $skHex): \Xhsm\Sm2PrivateKey
    {
        $fp = hash('sha256', strtolower($skHex));
        if (self::$sk === null || self::$skFp !== $fp) {
            self::$sk = \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $skHex);
            self::$skFp = $fp;
        }
        return self::$sk;
    }

    /** Import (or reuse) a public key. Hex is not retained as a cache key. */
    public static function publicKey(string $pkHex): \Xhsm\Sm2PublicKey
    {
        $fp = hash('sha256', strtolower($pkHex));
        if (self::$pk === null || self::$pkFp !== $fp) {
            self::$pk = \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $pkHex);
            self::$pkFp = $fp;
        }
        return self::$pk;
    }

    /**
     * @param string|\Xhsm\Sm2PrivateKey $sk hex (bootstrap) or opaque handle
     */
    public static function sign(string|\Xhsm\Sm2PrivateKey $sk, string $body, array $opts = []): string
    {
        $key = $sk instanceof \Xhsm\Sm2PrivateKey ? $sk : self::privateKey($sk);
        return $key->sign($body, $opts + [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    /**
     * @param string|\Xhsm\Sm2PublicKey $pk hex (bootstrap) or opaque handle
     */
    public static function verify(string|\Xhsm\Sm2PublicKey $pk, string $body, string $sig, array $opts = []): bool
    {
        $key = $pk instanceof \Xhsm\Sm2PublicKey ? $pk : self::publicKey($pk);
        return $key->verify($body, $sig, $opts + [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }
}
