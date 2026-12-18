<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Hyperf / Swoole: workers are long-lived.
 * - No process-global crypto registry (0.2 deleted Signature::register).
 * - No SM9 tempfile (SM9 feature off).
 * - Heavy encrypt: prefer task workers for large payloads.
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
