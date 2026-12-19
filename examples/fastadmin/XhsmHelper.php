<?php

declare(strict_types=1);

namespace app\common;

/**
 * FastAdmin / ThinkPHP5 thin helper for xhsm ≥ 1.2.5 (example-level only).
 *
 * Requires: ext-xhsm ≥ 1.2, config from application/extra/xhsm.php
 * Profiles use `alg` (legacy `kind` still accepted).
 *
 * Keys are imported once per env name (not re-imported every call) so key
 * material does not re-enter the Zend heap on every crypto operation.
 *
 * `key_encoding` (default HEX):
 * - HEX — env holds hex (blocked when xhsm.allow_hex_keys=0)
 * - BASE64 — env holds standard Base64 of raw key bytes (prod with HEX deny)
 * - BINARY — env holds raw key bytes (awkward in .env; prefer BASE64 or a file)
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

    private static function keyEncoding(array $p): string
    {
        return strtoupper((string) ($p['key_encoding'] ?? 'HEX'));
    }

    /** Decode env material → bytes suitable for Encoding::HEX or Encoding::BINARY. */
    private static function materialForImport(string $raw, string $encoding): array
    {
        return match ($encoding) {
            'HEX' => [\Xhsm\Encoding::HEX, $raw],
            'BINARY' => [\Xhsm\Encoding::BINARY, $raw],
            'BASE64' => (function () use ($raw) {
                $bin = base64_decode($raw, true);
                if ($bin === false || $bin === '') {
                    throw new \InvalidArgumentException('invalid Base64 key material in env');
                }
                return [\Xhsm\Encoding::BINARY, $bin];
            })(),
            default => throw new \InvalidArgumentException(
                'key_encoding must be HEX, BASE64, or BINARY'
            ),
        };
    }

    private static function sm4Key(array $p): \Xhsm\Sm4Key
    {
        $env = self::envName($p, 'key_env');
        $enc = self::keyEncoding($p);
        $cacheKey = $env . "\0" . $enc;
        if (!isset(self::$sm4[$cacheKey])) {
            [$importEnc, $material] = self::materialForImport(self::envValue($env), $enc);
            self::$sm4[$cacheKey] = \Xhsm\Sm4Key::import($importEnc, $material);
            unset($material);
        }
        return self::$sm4[$cacheKey];
    }

    private static function privateKey(array $p): \Xhsm\Sm2PrivateKey
    {
        $env = self::envName($p, 'sk_env');
        $enc = self::keyEncoding($p);
        $cacheKey = $env . "\0" . $enc;
        if (!isset(self::$sk[$cacheKey])) {
            [$importEnc, $material] = self::materialForImport(self::envValue($env), $enc);
            self::$sk[$cacheKey] = \Xhsm\Sm2PrivateKey::import($importEnc, $material);
            unset($material);
        }
        return self::$sk[$cacheKey];
    }

    private static function publicKey(array $p): \Xhsm\Sm2PublicKey
    {
        $env = self::envName($p, 'pk_env');
        $enc = self::keyEncoding($p);
        $cacheKey = $env . "\0" . $enc;
        if (!isset(self::$pk[$cacheKey])) {
            [$importEnc, $material] = self::materialForImport(self::envValue($env), $enc);
            self::$pk[$cacheKey] = \Xhsm\Sm2PublicKey::import($importEnc, $material);
            unset($material);
        }
        return self::$pk[$cacheKey];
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
        if (!empty($p['c1Prefix']) || !empty($p['c1_prefix'])) {
            $opts['c1Prefix'] = true;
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
