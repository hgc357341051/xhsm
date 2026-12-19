<?php

/**
 * IDE stubs for xhsm 1.9.1 (key-centric, Binary-first).
 * Not loaded at runtime — the Rust extension provides these symbols.
 *
 * Conventions:
 * - Business `$data` / plaintext / AAD = PHP binary strings (may contain NUL).
 * - Import keys via `import`; prefer Encoding::BINARY or Encoding::BASE64.
 * - SM4 IV/nonce is raw binary; ciphertext default Wire::BINARY; signatures default DER×HEX.
 * - Decrypt returns binary plaintext; decrypt errors blur to ERR_AUTH (incl. bad wire / IV).
 * - Verify bad wire → false (no ERR_DECODE oracle).
 * - Options: wrong-typed present keys OR unknown keys → ERR_INVALID_PARAM (Profile parity).
 * - php.ini: xhsm.allow_hex_keys (default 0), xhsm.scrub_zend_strings (default 0, experimental),
 *   xhsm.max_batch (default 10000, SYSTEM; FPM pool may lower via php_admin_value).
 * - Prefer Sm4Key::ctrStream / Sm3::hasher(); fromHex/toHex/HEX ctrStream/Sm3Hasher::__construct removed.
 * - Call wipe() on key handles at request end under php-fpm/www.
 * - SM9 classes exist only when built with Cargo feature `sm9` (default off).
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

    class Sig
    {
        public const DER = 'DER';
        public const RAW = 'RAW';
    }

    class Wire
    {
        public const HEX = 'HEX';
        public const BASE64 = 'BASE64';
        public const BASE64_URL = 'BASE64URL';
        public const BINARY = 'BINARY';
    }

    class Encoding
    {
        public const HEX = 'HEX';
        /** Raw key bytes (prefer). */
        public const BINARY = 'BINARY';
        /** Standard Base64 of raw key bytes (env-safe). */
        public const BASE64 = 'BASE64';
    }

    class Codec
    {
        public static function hexEncode(string $data): string {}
        /** @return string binary */
        public static function hexDecode(string $hex): string {}
        public static function base64Encode(string $data): string {}
        /** @return string binary */
        public static function base64Decode(string $data): string {}
        /** Base64URL encode (no padding); matches Wire::BASE64_URL. */
        public static function base64UrlEncode(string $data): string {}
        /** @return string binary; padding optional */
        public static function base64UrlDecode(string $data): string {}
        /** Encode raw bytes with a Wire encoding. */
        public static function encodeWire(string $data, string $wire): string {}
        /** @return string binary */
        public static function decodeWire(string $data, string $wire): string {}
        /** Pack raw IV ‖ ciphertext (no wire). */
        public static function packIvCt(string $iv, string $ciphertext): string {}
        /**
         * Unpack IV ‖ ciphertext.
         * @param string $ivLenOrMode byte length as string ("12") or mode (GCM/CBC/CTR/ECB)
         * @return list{string,string} [iv, ciphertext]
         */
        public static function unpackIvCt(string $blob, string $ivLenOrMode): array {}
    }

    class Sm2
    {
        public const CIPHER_C1C3C2 = 'C1C3C2';
        public const CIPHER_C1C2C3 = 'C1C2C3';
        public const CIPHER_ASN1 = 'ASN1';
        public const SIG_POLICY_PERMISSIVE = 'PERMISSIVE';
        public const SIG_POLICY_LOW_S = 'LOW_S';

        public static function generateKeyPair(): Sm2KeyPair {}
    }

    class Sm2KeyPair
    {
        public function getPrivateKey(): Sm2PrivateKey {}
        public function getPublicKey(): Sm2PublicKey {}
    }

    class Sm2PrivateKey
    {
        /** @param string $material HEX text, BINARY raw 32 bytes, or BASE64 of raw bytes */
        public static function import(string $encoding, string $material): self {}
        /** HEX / BINARY / BASE64 */
        public function export(string $encoding): string {}
        /** Zeroize key material early (php-fpm/www). Further use → ERR_INVALID_PARAM. */
        public function wipe(): void {}
        /** @param array<string,mixed>|null $options sig, wire, policy, userId (default DER×HEX, LowS) */
        public function sign(string $data, ?array $options = null): string {}
        /**
         * @param list<string> $messages ≤ xhsm.max_batch; total bytes ≤ 16 MiB
         * @param array<string,mixed>|null $options
         * @return list<string>
         */
        public function signMany(array $messages, ?array $options = null): array {}
        /** @param array<string,mixed>|null $options mode, wire (default BINARY); leading 04 C1 accepted */
        public function decrypt(string $ciphertext, ?array $options = null): string {}
    }

    class Sm2PublicKey
    {
        /** @param string $material HEX text, BINARY raw 64/65 bytes, or BASE64 */
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        /** Zeroize key material early (php-fpm/www). Further use → ERR_INVALID_PARAM. */
        public function wipe(): void {}
        /** @param array<string,mixed>|null $options mode, wire (default BINARY), c1Prefix */
        public function encrypt(string $data, ?array $options = null): string {}
        /** Bad wire → false (no throw). @param array<string,mixed>|null $options sig, wire, policy, userId */
        public function verify(string $data, string $signature, ?array $options = null): bool {}
        /**
         * @param list<string> $messages ≤ xhsm.max_batch; total bytes ≤ 16 MiB
         * @param list<string> $signatures
         * @param array<string,mixed>|null $options
         * @return list<bool>
         */
        public function verifyMany(array $messages, array $signatures, ?array $options = null): array {}
    }

    class Sm4Key
    {
        /** Cryptographically random 16-byte key. */
        public static function generate(): self {}
        /** @param string $material HEX / BINARY 16 bytes / BASE64 */
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        /** Zeroize key material early (php-fpm/www). Further use → ERR_INVALID_PARAM. */
        public function wipe(): void {}
        /** Incremental SM4-CTR from opaque key + raw binary IV. */
        public function ctrStream(string $iv): Sm4Ctr {}
        /** Incremental SM4-GCM encrypt; AAD fixed at open. Tag via Sm4Gcm::finalize(). */
        public function gcmEncryptStream(string $iv, ?string $aad = null): Sm4Gcm {}
        /** @param string $iv raw binary IV/nonce @param array<string,mixed>|null $options mode, aad, allowInsecureEcb, wire (default BINARY) */
        public function encrypt(string $iv, string $data, ?array $options = null): string {}
        public function decrypt(string $iv, string $data, ?array $options = null): string {}
        /** Encrypt and pack IV ‖ CT into one wire blob (default GCM × BINARY). */
        public function seal(string $data, ?array $options = null): string {}
        /** Unpack seal blob and decrypt (Auth-blur). */
        public function unseal(string $blob, ?array $options = null): string {}
    }

    class Sm3
    {
        /** @return string lowercase hex */
        public static function hash(string $data): string {}
        /** @return string raw 32 bytes */
        public static function hashBinary(string $data): string {}
        /** `$key` may be scrubbed when xhsm.scrub_zend_strings=1. @return string lowercase hex */
        public static function hmac(string $key, string $data): string {}
        /** `$key` may be scrubbed when xhsm.scrub_zend_strings=1. @return string raw 32 bytes */
        public static function hmacBinary(string $key, string $data): string {}
        /** Constant-time verify; $key scrubbable; $tag = raw 32 bytes or 64-char hex. Bad shape → false. */
        public static function hmacVerify(string $key, string $data, string $tag): bool {}
        public static function hasher(): Sm3Hasher {}
    }

    class Sm3Hasher
    {
        public function update(string $data): void {}
        /** @return string lowercase hex */
        public function digest(): string {}
        /** @return string raw 32 bytes */
        public function digestBinary(): string {}
    }

    class Sm4
    {
        public const MODE_ECB = 'ECB';
        public const MODE_CBC = 'CBC';
        public const MODE_CTR = 'CTR';
        public const MODE_GCM = 'GCM';

        /** @return string raw binary IV/nonce */
        public static function generateIv(string $mode): string {}
        /** @return string raw binary IV/nonce */
        public static function nonce(string $mode): string {}
    }

    class Sm4Ctr
    {
        /** @return string binary */
        public function update(string $data): string {}
    }

    /** Incremental SM4-GCM encrypt. Wire blob = concat(update chunks) ‖ finalize() tag. */
    class Sm4Gcm
    {
        /** @return string binary ciphertext chunk */
        public function update(string $data): string {}
        /** @return string binary 16-byte tag */
        public function finalize(): string {}
    }

    /**
     * Validated profile snapshot. Does not read env — import keys in userland.
     * With feature sm9: alg sm9_sign / sm9_enc also accepted.
     */
    class Profile
    {
        /** @param array<string,mixed> $options */
        public static function fromArray(array $options): self {}
        public function alg(): string {}
        /** @return list<string> */
        public function keys(): array {}
        public function get(string $key): ?string {}
        public function getBool(string $key): ?bool {}
    }

    /**
     * SM9 identity-based crypto (Cargo feature `sm9`, default off).
     * In-memory keys only — no tempfile / PEM-on-disk path.
     */
    class Sm9
    {
        public static function generateSignMasterKeyPair(): Sm9SignMasterKeyPair {}
        public static function generateEncMasterKeyPair(): Sm9EncMasterKeyPair {}
    }

    class Sm9SignMasterKeyPair
    {
        public function getPrivateKey(): Sm9MasterPrivateKey {}
        public function getPublicKey(): Sm9SignMasterPublicKey {}
    }

    class Sm9EncMasterKeyPair
    {
        public function getPrivateKey(): Sm9MasterPrivateKey {}
        public function getPublicKey(): Sm9EncMasterPublicKey {}
    }

    class Sm9MasterPrivateKey
    {
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        public function extractSignUserKey(string $id): Sm9UserSignPrivateKey {}
        public function extractEncUserKey(string $id): Sm9UserEncPrivateKey {}
    }

    class Sm9SignMasterPublicKey
    {
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        /** @param array<string,mixed>|null $options wire (default BINARY) */
        public function verify(string $id, string $data, string $signature, ?array $options = null): bool {}
    }

    class Sm9EncMasterPublicKey
    {
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        /** @param array<string,mixed>|null $options wire (default BINARY) */
        public function encrypt(string $id, string $data, ?array $options = null): string {}
    }

    class Sm9UserSignPrivateKey
    {
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        /** @param array<string,mixed>|null $options wire (default BINARY) */
        public function sign(string $data, Sm9SignMasterPublicKey $masterPublicKey, ?array $options = null): string {}
    }

    class Sm9UserEncPrivateKey
    {
        public static function import(string $encoding, string $material): self {}
        public function export(string $encoding): string {}
        /** @param array<string,mixed>|null $options wire (default BINARY); auth/wire fail → ERR_AUTH */
        public function decrypt(string $id, string $ciphertext, ?array $options = null): string {}
    }
}
