<?php
declare(strict_types=1);
/** xhsm 1.0 thin helper — import keys then use opaque handles. See examples/plain-php/. */
final class XhsmCrypto
{
    public static function sign(string $skHex, string $body): string
    {
        return \Xhsm\Sm2PrivateKey::import('HEX', $skHex)->sign($body, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    public static function verify(string $pkHex, string $body, string $sig): bool
    {
        return \Xhsm\Sm2PublicKey::import('HEX', $pkHex)->verify($body, $sig, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }
}
