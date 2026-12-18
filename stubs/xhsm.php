<?php

/**
 * IDE stubs for xhsm 0.2 (Binary-first).
 * Not loaded at runtime — the Rust extension provides these symbols.
 */

function xhsm_version(): string {}

namespace Xhsm {

    class Exception extends \Exception
    {
        public const ERR_INVALID_FORMAT = 1001;
        public const ERR_INVALID_KEY = 1002;
        public const ERR_INVALID_PARAM = 1003;
        public const ERR_DECODE = 1004;
        public const ERR_INTERNAL = 1005;
        public const ERR_UNSUPPORTED = 1006;
        public const ERR_AUTH = 1007;
    }

    class Format
    {
        public const DER_HEX = 'DER_HEX';
        public const RAW_HEX = 'RAW_HEX';
        public const DER_BASE64 = 'DER_BASE64';
        public const RAW_BASE64 = 'RAW_BASE64';
    }

    class Codec
    {
        public static function hexEncode(string $data): string {}
        public static function hexDecode(string $hex): string {}
        public static function base64Encode(string $data): string {}
        public static function base64Decode(string $data): string {}
    }

    class Sm2
    {
        /** @return array{private_key: string, public_key: string} */
        public static function generateKeyPair(): array {}

        public static function encrypt(string $publicKeyHex, string $data, ?string $mode = 'C1C3C2'): string {}

        /** @return string binary plaintext */
        public static function decrypt(string $privateKeyHex, string $ciphertextHex, ?string $mode = 'C1C3C2'): string {}

        public static function sign(string $privateKeyHex, string $data, ?string $fmt = Format::DER_HEX): string {}

        public static function verify(string $publicKeyHex, string $data, string $signature, ?string $fmt = Format::DER_HEX): bool {}

        public static function signWithId(string $privateKeyHex, string $data, string $userId, ?string $fmt = Format::DER_HEX): string {}

        public static function verifyWithId(string $publicKeyHex, string $data, string $signature, string $userId, ?string $fmt = Format::DER_HEX): bool {}
    }

    class Sm3
    {
        public static function hash(string $data): string {}

        public static function hmac(string $key, string $data): string {}
    }

    class Sm4
    {
        public static function encrypt(
            string $keyHex,
            string $ivHex,
            string $data,
            ?string $mode = 'CBC',
            ?string $aad = null,
            ?bool $allowInsecureEcb = false
        ): string {}

        /** @return string binary plaintext */
        public static function decrypt(
            string $keyHex,
            string $ivHex,
            string $dataHex,
            ?string $mode = 'CBC',
            ?string $aad = null,
            ?bool $allowInsecureEcb = false
        ): string {}

        public static function generateIv(string $mode): string {}
    }
}
