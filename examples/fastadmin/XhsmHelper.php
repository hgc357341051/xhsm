<?php

declare(strict_types=1);

namespace app\common;

/**
 * FastAdmin / ThinkPHP5 thin helper for xhsm ≥ 1.2 (example-level only).
 *
 * Requires: ext-xhsm ≥ 1.2, config from application/extra/xhsm.php
 * Profiles use `alg` (legacy `kind` still accepted).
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
        // Validate schema via extension (accepts alg or kind).
        \Xhsm\Profile::fromArray($profiles[$name]);
        return $profiles[$name] + ['_name' => $name];
    }

    /** Resolve `alg` or legacy `kind`. */
    private static function algOf(array $p): string
    {
        $alg = (string) ($p['alg'] ?? $p['kind'] ?? '');
        return match ($alg) {
            'sm4', 'sm2_sign', 'sm2_pke' => $alg,
            default => throw new \InvalidArgumentException('profile missing alg (or kind)'),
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
        if (self::algOf($p) !== 'sm4') {
            throw new \InvalidArgumentException('encryptBody needs alg=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = \Xhsm\Sm4Key::import(\Xhsm\Encoding::HEX, self::envKey($p, 'key_env'));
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
        if (self::algOf($p) !== 'sm4') {
            throw new \InvalidArgumentException('decryptBody needs alg=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = \Xhsm\Sm4Key::import(\Xhsm\Encoding::HEX, self::envKey($p, 'key_env'));
        $aad = (string) ($p['aad'] ?? '');
        return $key->decrypt($ivHex, $ctHex, [
            'mode' => $mode,
            'aad' => $aad,
        ]);
    }

    public static function sign(string $profile, string $body, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_sign') {
            throw new \InvalidArgumentException('sign needs alg=sm2_sign');
        }
        $sk = \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, self::envKey($p, 'sk_env'));
        return $sk->sign($body, self::signOpts($p));
    }

    public static function verify(string $profile, string $body, string $sig, ?array $config = null): bool
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_sign') {
            throw new \InvalidArgumentException('verify needs alg=sm2_sign');
        }
        $pk = \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, self::envKey($p, 'pk_env'));
        return $pk->verify($body, $sig, self::signOpts($p));
    }

    public static function encryptField(string $profile, string $plain, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_pke') {
            throw new \InvalidArgumentException('encryptField needs alg=sm2_pke');
        }
        $pk = \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, self::envKey($p, 'pk_env'));
        $mode = (string) ($p['mode'] ?? 'C1C3C2');
        return $pk->encrypt($plain, ['mode' => $mode]);
    }

    public static function decryptField(string $profile, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_pke') {
            throw new \InvalidArgumentException('decryptField needs alg=sm2_pke');
        }
        $sk = \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, self::envKey($p, 'sk_env'));
        $mode = (string) ($p['mode'] ?? 'C1C3C2');
        return $sk->decrypt($ctHex, ['mode' => $mode]);
    }

    /** @return array<string,mixed> */
    private static function signOpts(array $p): array
    {
        $fmt = (string) ($p['format'] ?? $p['fmt'] ?? '');
        $opts = [];
        if ($fmt !== '') {
            $opts['format'] = $fmt; // legacy combined token (also accepts fmt)
        } else {
            $opts['sig'] = (string) ($p['sig'] ?? 'DER');
            $opts['wire'] = (string) ($p['wire'] ?? 'HEX');
        }
        if (isset($p['user_id']) || isset($p['userId'])) {
            $opts['user_id'] = (string) ($p['user_id'] ?? $p['userId']);
        }
        if (isset($p['policy'])) {
            $opts['policy'] = (string) $p['policy'];
        }
        return $opts;
    }
}
