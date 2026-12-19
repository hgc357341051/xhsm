<?php

declare(strict_types=1);

namespace app\common;

/**
 * FastAdmin / ThinkPHP5 thin helper for xhsm 1.0 (example-level only).
 *
 * Requires: ext-xhsm ≥ 1.0, config from application/extra/xhsm.php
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
        // Validate schema via extension (D5).
        \Xhsm\Profile::fromArray($profiles[$name] + ['alg' => self::inferAlg($profiles[$name])]);
        return $profiles[$name] + ['_name' => $name];
    }

    private static function inferAlg(array $p): string
    {
        return match ((string) ($p['kind'] ?? '')) {
            'sm4' => 'sm4',
            'sm2_sign' => 'sm2_sign',
            'sm2_pke' => 'sm2_pke',
            default => throw new \InvalidArgumentException('profile missing kind'),
        };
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

    public static function encryptBody(string $profile, string $plain, ?array $config = null): array
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm4') {
            throw new \InvalidArgumentException('encryptBody needs kind=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = \Xhsm\Sm4Key::import('HEX', self::envKey($p, 'key_env'));
        $iv = \Xhsm\Sm4::nonce($mode);
        $aad = (string) ($p['aad'] ?? '');
        $ct = $key->encrypt($iv, $plain, [
            'mode' => $mode,
            'aad' => $aad,
        ]);
        return ['iv' => $iv, 'ct' => $ct, 'alg' => 'SM4-' . $mode];
    }

    public static function decryptBody(string $profile, string $ivHex, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm4') {
            throw new \InvalidArgumentException('decryptBody needs kind=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = \Xhsm\Sm4Key::import('HEX', self::envKey($p, 'key_env'));
        $aad = (string) ($p['aad'] ?? '');
        return $key->decrypt($ivHex, $ctHex, [
            'mode' => $mode,
            'aad' => $aad,
        ]);
    }

    public static function sign(string $profile, string $body, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_sign') {
            throw new \InvalidArgumentException('sign needs kind=sm2_sign');
        }
        $sk = \Xhsm\Sm2PrivateKey::import('HEX', self::envKey($p, 'sk_env'));
        $opts = self::signOpts($p);
        return $sk->sign($body, $opts);
    }

    public static function verify(string $profile, string $body, string $sig, ?array $config = null): bool
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_sign') {
            throw new \InvalidArgumentException('verify needs kind=sm2_sign');
        }
        $pk = \Xhsm\Sm2PublicKey::import('HEX', self::envKey($p, 'pk_env'));
        return $pk->verify($body, $sig, self::signOpts($p));
    }

    public static function encryptField(string $profile, string $plain, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_pke') {
            throw new \InvalidArgumentException('encryptField needs kind=sm2_pke');
        }
        $pk = \Xhsm\Sm2PublicKey::import('HEX', self::envKey($p, 'pk_env'));
        $mode = (string) ($p['mode'] ?? 'C1C3C2');
        return $pk->encrypt($plain, ['mode' => $mode]);
    }

    public static function decryptField(string $profile, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (($p['kind'] ?? '') !== 'sm2_pke') {
            throw new \InvalidArgumentException('decryptField needs kind=sm2_pke');
        }
        $sk = \Xhsm\Sm2PrivateKey::import('HEX', self::envKey($p, 'sk_env'));
        $mode = (string) ($p['mode'] ?? 'C1C3C2');
        return $sk->decrypt($ctHex, ['mode' => $mode]);
    }

    /** @return array<string,mixed> */
    private static function signOpts(array $p): array
    {
        $fmt = (string) ($p['format'] ?? '');
        $opts = [];
        if ($fmt !== '') {
            $opts['fmt'] = $fmt; // legacy combined token still accepted in options
        } else {
            $opts['sig'] = (string) ($p['sig'] ?? 'DER');
            $opts['wire'] = (string) ($p['wire'] ?? 'HEX');
        }
        if (isset($p['user_id'])) {
            $opts['userId'] = (string) $p['user_id'];
        }
        if (isset($p['policy'])) {
            $opts['policy'] = (string) $p['policy'];
        }
        return $opts;
    }
}
