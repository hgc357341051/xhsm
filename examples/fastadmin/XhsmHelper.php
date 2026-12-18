<?php

declare(strict_types=1);

namespace app\common;

/**
 * FastAdmin / ThinkPHP5 thin helper (example-level only).
 *
 * Usage:
 *   XhsmHelper::encryptBody('api_body_gcm', $jsonBinary);
 *   XhsmHelper::decryptBody('api_body_gcm', $ivHex, $ctHex);
 *   XhsmHelper::sign('payment_raw_hex', $bodyBinary);
 *   XhsmHelper::verify('miniprogram_der_b64', $bodyBinary, $sig);
 *   XhsmHelper::encryptField('sm2_field', $plainBinary);
 *
 * Requires: ext-xhsm ≥ 0.2, config from application/extra/xhsm.php
 * (or pass $config array). No Packagist SDK; no Scenario classes.
 */
final class XhsmHelper
{
    /** @param array<string,mixed>|null $config full xhsm.php return value */
    public static function profile(string $name, ?array $config = null): array
    {
        $cfg = $config ?? (function_exists('config') ? (array) config('xhsm') : []);
        $profiles = $cfg['profiles'] ?? [];
        if ($name === '' && isset($cfg['default_profile'])) {
            $name = (string) $cfg['default_profile'];
        }
        if (!isset($profiles[$name]) || !is_array($profiles[$name])) {
            throw new \InvalidArgumentException("xhsm profile not found: {$name}");
        }
        return $profiles[$name] + ['_name' => $name];
    }

    private static function envKey(array $p, string $field): string
    {
        $envName = (string) ($p[$field] ?? '');
        if ($envName === '') {
            throw new \InvalidArgumentException("profile missing {$field}");
        }
        $v = getenv($envName);
        if ($v === false || $v === '') {
            throw new \RuntimeException("env {$envName} empty — set in .env, do not commit secrets");
        }
        return $v;
    }

    /**
     * SM4-GCM (or CBC): returns ['iv' => hex, 'ct' => hex].
     * $plain = business binary (e.g. json_encode result as string bytes).
     */
    public static function encryptBody(string $profile, string $plain, ?array $config = null): array
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm4') {
            throw new \InvalidArgumentException('encryptBody needs kind=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = self::envKey($p, 'key_env');
        $iv = \Xhsm\Sm4::generateIv($mode);
        $aad = (string) ($p['aad'] ?? '');
        $ct = \Xhsm\Sm4::encrypt($key, $iv, $plain, $mode, $aad === '' ? null : $aad);
        return ['iv' => $iv, 'ct' => $ct, 'alg' => 'SM4-' . $mode];
    }

    /** @return string binary plaintext */
    public static function decryptBody(string $profile, string $ivHex, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm4') {
            throw new \InvalidArgumentException('decryptBody needs kind=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = self::envKey($p, 'key_env');
        $aad = (string) ($p['aad'] ?? '');
        return \Xhsm\Sm4::decrypt($key, $ivHex, $ctHex, $mode, $aad === '' ? null : $aad);
    }

    public static function sign(string $profile, string $body, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_sign') {
            throw new \InvalidArgumentException('sign needs kind=sm2_sign');
        }
        $sk = self::envKey($p, 'sk_env');
        $fmt = (string) ($p['format'] ?? \Xhsm\Format::DER_HEX);
        $uid = (string) ($p['user_id'] ?? '1234567812345678');
        if ($uid === '1234567812345678') {
            return \Xhsm\Sm2::sign($sk, $body, $fmt);
        }
        return \Xhsm\Sm2::signWithId($sk, $body, $uid, $fmt);
    }

    public static function verify(string $profile, string $body, string $sig, ?array $config = null): bool
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_sign') {
            throw new \InvalidArgumentException('verify needs kind=sm2_sign');
        }
        $pk = self::envKey($p, 'pk_env');
        $fmt = (string) ($p['format'] ?? \Xhsm\Format::DER_HEX);
        $uid = (string) ($p['user_id'] ?? '1234567812345678');
        if ($uid === '1234567812345678') {
            return \Xhsm\Sm2::verify($pk, $body, $sig, $fmt);
        }
        return \Xhsm\Sm2::verifyWithId($pk, $body, $sig, $uid, $fmt);
    }

    /** SM2-PKE field encrypt → ciphertext hex. Peer must accept C1 without 0x04. */
    public static function encryptField(string $profile, string $plain, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_pke') {
            throw new \InvalidArgumentException('encryptField needs kind=sm2_pke');
        }
        $pk = self::envKey($p, 'pk_env');
        $mode = (string) ($p['mode'] ?? 'C1C3C2');
        return \Xhsm\Sm2::encrypt($pk, $plain, $mode);
    }

    /** @return string binary plaintext */
    public static function decryptField(string $profile, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_pke') {
            throw new \InvalidArgumentException('decryptField needs kind=sm2_pke');
        }
        $sk = self::envKey($p, 'sk_env');
        $mode = (string) ($p['mode'] ?? 'C1C3C2');
        return \Xhsm\Sm2::decrypt($sk, $ctHex, $mode);
    }
}
