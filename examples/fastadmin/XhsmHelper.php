<?php

declare(strict_types=1);

namespace app\common;

/**
 * FastAdmin / ThinkPHP5 thin helper for xhsm ≥ 1.2.2 (example-level only).
 *
 * Requires: ext-xhsm ≥ 1.2, config from application/extra/xhsm.php
 * Profiles use `alg` (legacy `kind` still accepted).
 *
 * Keys are imported once per env name (not re-imported every call) so hex
 * material does not re-enter the Zend heap on every crypto operation.
 */
final class XhsmHelper
{
    /** @var array<string,\Xhsm\Sm4Key> */
    private static array $sm4 = [];
    /** @var array<string,\Xhsm\Sm2PrivateKey> */
    private static array $sk = [];
    /** @var array<string,\Xhsm\Sm2PublicKey> */
    private static array $pk = [];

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

    private static function envName(array $p, string $field): string
    {
        $envName = (string) ($p[$field] ?? '');
        if ($envName === '') {
            throw new \InvalidArgumentException("profile missing {$field}");
        }
        return $envName;
    }

    private static function envValue(string $envName): string
    {
        $v = getenv($envName);
        if ($v === false || $v === '') {
            throw new \RuntimeException("env {$envName} empty — set in .env, do not commit secrets");
        }
        return $v;
    }

    private static function sm4Key(array $p): \Xhsm\Sm4Key
    {
        $env = self::envName($p, 'key_env');
        if (!isset(self::$sm4[$env])) {
            self::$sm4[$env] = \Xhsm\Sm4Key::import(\Xhsm\Encoding::HEX, self::envValue($env));
        }
        return self::$sm4[$env];
    }

    private static function privateKey(array $p): \Xhsm\Sm2PrivateKey
    {
        $env = self::envName($p, 'sk_env');
        if (!isset(self::$sk[$env])) {
            self::$sk[$env] = \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, self::envValue($env));
        }
        return self::$sk[$env];
    }

    private static function publicKey(array $p): \Xhsm\Sm2PublicKey
    {
        $env = self::envName($p, 'pk_env');
        if (!isset(self::$pk[$env])) {
            self::$pk[$env] = \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, self::envValue($env));
        }
        return self::$pk[$env];
    }

    /** @return array<string,mixed> */
    private static function sm4Opts(array $p): array
    {
        $opts = [
            'mode' => (string) ($p['mode'] ?? 'GCM'),
            'aad' => (string) ($p['aad'] ?? ''),
        ];
        if (isset($p['wire'])) {
            $opts['wire'] = (string) $p['wire'];
        }
        if (!empty($p['allowInsecureEcb'])) {
            $opts['allowInsecureEcb'] = true;
        }
        return $opts;
    }

    /** @return array<string,mixed> */
    private static function pkeOpts(array $p): array
    {
        $opts = [
            'mode' => (string) ($p['mode'] ?? 'C1C3C2'),
        ];
        if (isset($p['wire'])) {
            $opts['wire'] = (string) $p['wire'];
        }
        return $opts;
    }

    public static function encryptBody(string $profile, string $plain, ?array $config = null): array
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm4') {
            throw new \InvalidArgumentException('encryptBody needs alg=sm4');
        }
        $mode = (string) ($p['mode'] ?? 'GCM');
        $key = self::sm4Key($p);
        $iv = \Xhsm\Sm4::nonce($mode);
        $ct = $key->encrypt($iv, $plain, self::sm4Opts($p));
        return ['iv' => $iv, 'ct' => $ct, 'alg' => 'SM4-' . $mode];
    }

    public static function decryptBody(string $profile, string $ivHex, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm4') {
            throw new \InvalidArgumentException('decryptBody needs alg=sm4');
        }
        return self::sm4Key($p)->decrypt($ivHex, $ctHex, self::sm4Opts($p));
    }

    public static function sign(string $profile, string $body, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_sign') {
            throw new \InvalidArgumentException('sign needs alg=sm2_sign');
        }
        return self::privateKey($p)->sign($body, self::signOpts($p));
    }

    public static function verify(string $profile, string $body, string $sig, ?array $config = null): bool
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_sign') {
            throw new \InvalidArgumentException('verify needs alg=sm2_sign');
        }
        return self::publicKey($p)->verify($body, $sig, self::signOpts($p));
    }

    public static function encryptField(string $profile, string $plain, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_pke') {
            throw new \InvalidArgumentException('encryptField needs alg=sm2_pke');
        }
        return self::publicKey($p)->encrypt($plain, self::pkeOpts($p));
    }

    public static function decryptField(string $profile, string $ctHex, ?array $config = null): string
    {
        $p = self::profile($profile, $config);
        if (self::algOf($p) !== 'sm2_pke') {
            throw new \InvalidArgumentException('decryptField needs alg=sm2_pke');
        }
        return self::privateKey($p)->decrypt($ctHex, self::pkeOpts($p));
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
        } elseif (isset($p['sigPolicy'])) {
            $opts['policy'] = (string) $p['sigPolicy'];
        }
        return $opts;
    }
}
