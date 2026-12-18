<?php

declare(strict_types=1);

/**
 * Thin application helper — copy into your project. Not a Composer package.
 * Requires ext-xhsm >= 0.2.
 */
final class XhsmCrypto
{
    public static function requireExtension(): void
    {
        if (!extension_loaded('xhsm')) {
            throw new RuntimeException('xhsm extension required (PHP 8.1+)');
        }
    }

    public static function signBody(string $skHex, string $body): string
    {
        self::requireExtension();
        return Xhsm\Sm2::sign($skHex, $body, Xhsm\Format::DER_HEX);
    }

    public static function verifyBody(string $pkHex, string $body, string $sig): bool
    {
        self::requireExtension();
        return Xhsm\Sm2::verify($pkHex, $body, $sig, Xhsm\Format::DER_HEX);
    }
}
