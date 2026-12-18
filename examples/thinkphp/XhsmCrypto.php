<?php

declare(strict_types=1);

namespace app\common;

/**
 * ThinkPHP example-level helper only (Phase 0 freeze).
 * Replaces the old xhsm/thinkphp Wrapper / Manager / Scenario surface.
 */
final class XhsmCrypto
{
    public static function sign(string $skHex, string $body, string $format = \Xhsm\Format::DER_HEX): string
    {
        return \Xhsm\Sm2::sign($skHex, $body, $format);
    }

    public static function verify(string $pkHex, string $body, string $sig, string $format = \Xhsm\Format::DER_HEX): bool
    {
        return \Xhsm\Sm2::verify($pkHex, $body, $sig, $format);
    }
}
