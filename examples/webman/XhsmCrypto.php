<?php

declare(strict_types=1);

namespace app\support;

/**
 * webman (workerman) long-lived HTTP workers — same rules as Hyperf/Swoole:
 * no process-global crypto registry; no SM9 tempfile; avoid blocking the worker
 * with huge payloads (queue if needed). Config via webman's own config files.
 */
final class XhsmCrypto
{
    public static function signBody(string $body): string
    {
        $sk = (string) config('xhsm.private_key_hex');
        return \Xhsm\Sm2::sign($sk, $body, \Xhsm\Format::DER_HEX);
    }

    public static function verifyBody(string $body, string $sig): bool
    {
        $pk = (string) config('xhsm.public_key_hex');
        return \Xhsm\Sm2::verify($pk, $body, $sig, \Xhsm\Format::DER_HEX);
    }
}
