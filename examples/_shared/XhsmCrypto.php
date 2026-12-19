<?php

declare(strict_types=1);

/**
 * Shared thin helper for xhsm 1.2 — import once, reuse opaque handles.
 * Not a Packagist SDK. Framework examples require this file.
 */
final class XhsmCrypto
{
    /** @var array<string, \Xhsm\Sm2PrivateKey> */
    private static array $sk = [];
    /** @var array<string, \Xhsm\Sm2PublicKey> */
    private static array $pk = [];

    public static function privateKey(string $skHex): \Xhsm\Sm2PrivateKey
    {
        return self::$sk[$skHex] ??= \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $skHex);
    }

    public static function publicKey(string $pkHex): \Xhsm\Sm2PublicKey
    {
        return self::$pk[$pkHex] ??= \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $pkHex);
    }

    public static function sign(string $skHex, string $body): string
    {
        return self::privateKey($skHex)->sign($body, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    public static function verify(string $pkHex, string $body, string $sig): bool
    {
        return self::publicKey($pkHex)->verify($body, $sig, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }
}
