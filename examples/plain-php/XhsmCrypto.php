<?php

declare(strict_types=1);

/**
 * Thin plain-PHP helper for xhsm 1.0 (opaque keys).
 * Copy into your app; not a Packagist SDK.
 */
final class XhsmCrypto
{
    public static function sign(string $skHex, string $body): string
    {
        $sk = Xhsm\Sm2PrivateKey::import('HEX', $skHex);
        return $sk->sign($body, [
            'sig' => Xhsm\Sig::DER,
            'wire' => Xhsm\Wire::HEX,
        ]);
    }

    public static function verify(string $pkHex, string $body, string $sig): bool
    {
        $pk = Xhsm\Sm2PublicKey::import('HEX', $pkHex);
        return $pk->verify($body, $sig, [
            'sig' => Xhsm\Sig::DER,
            'wire' => Xhsm\Wire::HEX,
        ]);
    }
}
