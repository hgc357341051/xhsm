<?php

/**
 * IDE stubs for xhsm 0.2.7 (Binary-first).
 * Not loaded at runtime — the Rust extension provides these symbols.
 *
 * Conventions:
 * - Business `$data` / plaintext / AAD = PHP binary strings (may contain NUL).
 * - Keys and IVs = lowercase hex strings.
 * - Ciphertext / signatures / digests returned as hex (or Format wire encoding).
 * - Decrypt returns binary plaintext.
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
        /** GCM tag / SM2 C3 / blurred CBC decrypt failure */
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
        /** @throws Exception */
        public static function hexEncode(string $data): string {}

        /**
         * @return string binary
         * @throws Exception
         */
        public static function hexDecode(string $hex): string {}

        /** @throws Exception */
        public static function base64Encode(string $data): string {}

        /**
         * @return string binary
         * @throws Exception
         */
        public static function base64Decode(string $data): string {}
    }

    class Sm2
    {
        public const CIPHER_C1C3C2 = 'C1C3C2';
        public const CIPHER_C1C2C3 = 'C1C2C3';
        public const CIPHER_ASN1 = 'ASN1';

        /** Accept high-s signatures on verify (default). */
        public const SIG_POLICY_PERMISSIVE = 'PERMISSIVE';
        /** Reject high-s on verify; sign path re-rolls until low-s (default for sign). */
        public const SIG_POLICY_LOW_S = 'LOW_S';

        /**
         * @return array{private_key: string, public_key: string} hex keys (public has 04 prefix)
         * @throws Exception
         */
        public static function generateKeyPair(): array {}

        /** @throws Exception */
        public static function generateKeyPairHandles(): Sm2KeyPair {}

        /**
         * @param string $publicKeyHex uncompressed hex (64 or 65 bytes / with optional 04)
         * @param string $data binary plaintext
         * @param string|null $mode CIPHER_* (default C1C3C2); C1 is 64-byte X||Y with no 04
         * @return string hex ciphertext
         * @throws Exception
         */
        public static function encrypt(string $publicKeyHex, string $data, ?string $mode = self::CIPHER_C1C3C2): string {}

        /**
         * @return string binary plaintext
         * @throws Exception ERR_AUTH on C3 failure
         */
        public static function decrypt(string $privateKeyHex, string $ciphertextHex, ?string $mode = self::CIPHER_C1C3C2): string {}

        /**
         * @param string $data binary message
         * @param string|null $fmt Format::*
         * @return string signature in wire encoding of $fmt
         * @throws Exception
         */
        public static function sign(string $privateKeyHex, string $data, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = self::SIG_POLICY_LOW_S): string {}

        /**
         * Invalid signature → false. Unparseable signature / bad key → Exception.
         *
         * @param string $data binary message
         * @throws Exception
         */
        public static function verify(string $publicKeyHex, string $data, string $signature, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = self::SIG_POLICY_PERMISSIVE): bool {}

        /**
         * @throws Exception
         */
        public static function signWithId(string $privateKeyHex, string $data, string $userId, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = self::SIG_POLICY_LOW_S): string {}

        /**
         * @throws Exception
         */
        public static function verifyWithId(string $publicKeyHex, string $data, string $signature, string $userId, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = self::SIG_POLICY_PERMISSIVE): bool {}

        /** @param array<string, mixed> $options fmt, sigPolicy, userId */
        public static function signWithOptions(string $privateKeyHex, string $data, array $options): string {}

        /** @param array<string, mixed> $options fmt, sigPolicy, userId */
        public static function verifyWithOptions(string $publicKeyHex, string $data, string $signature, array $options): bool {}

        /** @param array<string, mixed> $options mode */
        public static function encryptWithOptions(string $publicKeyHex, string $data, array $options): string {}

        /** @param array<string, mixed> $options mode */
        public static function decryptWithOptions(string $privateKeyHex, string $ciphertextHex, array $options): string {}
    }

    class Sm2KeyPair
    {
        public function getPrivateKey(): Sm2PrivateKey {}
        public function getPublicKey(): Sm2PublicKey {}
    }

    /**
     * Opaque SM2 private key (preferred over long-lived hex in PHP variables).
     */
    class Sm2PrivateKey
    {
        public static function fromHex(string $hex): self {}
        /** @throws Exception */
        public function toHex(): string {}
        public function sign(string $data, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = Sm2::SIG_POLICY_LOW_S): string {}
        public function signWithId(string $data, string $userId, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = Sm2::SIG_POLICY_LOW_S): string {}
        public function signWithOptions(string $data, array $options): string {}
        public function decrypt(string $ciphertextHex, ?string $mode = Sm2::CIPHER_C1C3C2): string {}
        public function decryptWithOptions(string $ciphertextHex, array $options): string {}
    }

    class Sm2PublicKey
    {
        public static function fromHex(string $hex): self {}
        public function toHex(): string {}
        public function encrypt(string $data, ?string $mode = Sm2::CIPHER_C1C3C2): string {}
        public function encryptWithOptions(string $data, array $options): string {}
        public function verify(string $data, string $signature, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = Sm2::SIG_POLICY_PERMISSIVE): bool {}
        public function verifyWithId(string $data, string $signature, string $userId, ?string $fmt = Format::DER_HEX, ?string $sigPolicy = Sm2::SIG_POLICY_PERMISSIVE): bool {}
        public function verifyWithOptions(string $data, string $signature, array $options): bool {}
    }

    class Sm4Key
    {
        public static function fromHex(string $hex): self {}
        public function encrypt(string $ivHex, string $data, ?string $mode = Sm4::MODE_CBC, ?string $aad = null, ?bool $allowInsecureEcb = false): string {}
        public function decrypt(string $ivHex, string $dataHex, ?string $mode = Sm4::MODE_CBC, ?string $aad = null, ?bool $allowInsecureEcb = false): string {}
        public function encryptWithOptions(string $ivHex, string $data, array $options): string {}
        public function decryptWithOptions(string $ivHex, string $dataHex, array $options): string {}
    }

    class Sm3
    {
        /**
         * @param string $data binary
         * @return string lowercase hex digest
         * @throws Exception
         */
        public static function hash(string $data): string {}

        /**
         * @param string $key binary HMAC key
         * @param string $data binary
         * @return string lowercase hex
         * @throws Exception
         */
        public static function hmac(string $key, string $data): string {}

        public static function hasher(): Sm3Hasher {}
    }

    /**
     * Incremental SM3; call `digest()` once when done (hasher is then finalized).
     */
    class Sm3Hasher
    {
        /** @throws Exception */
        public function update(string $data): void {}

        /** @throws Exception */
        public function digest(): string {}
    }

    class Sm4
    {
        public const MODE_ECB = 'ECB';
        public const MODE_CBC = 'CBC';
        public const MODE_CTR = 'CTR';
        public const MODE_GCM = 'GCM';

        /**
         * @param string $keyHex 32 hex chars (16 bytes)
         * @param string $ivHex hex IV/nonce (empty for ECB)
         * @param string $data binary plaintext
         * @param string|null $mode MODE_* (default CBC)
         * @param string|null $aad binary AAD (GCM only)
         * @param bool|null $allowInsecureEcb required true for ECB
         * @return string hex ciphertext (GCM = CT||Tag)
         * @throws Exception
         */
        public static function encrypt(
            string $keyHex,
            string $ivHex,
            string $data,
            ?string $mode = self::MODE_CBC,
            ?string $aad = null,
            ?bool $allowInsecureEcb = false
        ): string {}

        /**
         * @return string binary plaintext
         * @throws Exception ERR_AUTH on GCM tag / blurred CBC failure
         */
        public static function decrypt(
            string $keyHex,
            string $ivHex,
            string $dataHex,
            ?string $mode = self::MODE_CBC,
            ?string $aad = null,
            ?bool $allowInsecureEcb = false
        ): string {}

        /**
         * @param string $mode MODE_CBC|MODE_CTR|MODE_GCM
         * @return string hex IV/nonce
         * @throws Exception
         */
        public static function generateIv(string $mode): string {}

        /** @param array<string, mixed> $options mode, aad, allowInsecureEcb */
        public static function encryptWithOptions(string $keyHex, string $ivHex, string $data, array $options): string {}

        /** @param array<string, mixed> $options mode, aad, allowInsecureEcb */
        public static function decryptWithOptions(string $keyHex, string $ivHex, string $dataHex, array $options): string {}
    }
}
