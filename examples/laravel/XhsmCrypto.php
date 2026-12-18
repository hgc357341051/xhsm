<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Copy into app/Support. Bind in a provider only if you want DI —
 * the helper itself is stateless. Octane/Swoole: no process-global registry.
 */
final class XhsmCrypto
{
    public static function signBody(string $body): string
    {
        $sk = (string) config('services.xhsm.private_key_hex');
        return \Xhsm\Sm2::sign($sk, $body, \Xhsm\Format::DER_HEX);
    }

    public static function verifyBody(string $body, string $sig): bool
    {
        $pk = (string) config('services.xhsm.public_key_hex');
        return \Xhsm\Sm2::verify($pk, $body, $sig, \Xhsm\Format::DER_HEX);
    }
}
