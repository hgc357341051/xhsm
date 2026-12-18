<?php

declare(strict_types=1);

namespace app\components;

/**
 * Yii2/Yii3: copy as a component or plain helper. No extension dependency on Yii.
 */
final class XhsmCrypto
{
    public static function sign(string $skHex, string $body): string
    {
        return \Xhsm\Sm2::sign($skHex, $body, \Xhsm\Format::DER_HEX);
    }

    public static function verify(string $pkHex, string $body, string $sig): bool
    {
        return \Xhsm\Sm2::verify($pkHex, $body, $sig, \Xhsm\Format::DER_HEX);
    }
}
