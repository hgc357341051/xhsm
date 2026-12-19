<?php
declare(strict_types=1);

/**
 * Symfony-shaped thin helper — import key material once at construct; hold opaque handles only.
 * Prefer this pattern over per-request hex args in long-lived workers.
 *
 * $encoding: BASE64 (default; Base64 of raw → BINARY import), BINARY, or HEX.
 * With xhsm.allow_hex_keys=0 use BASE64 or BINARY (not HEX).
 */
final class XhsmSigner
{
    private \Xhsm\Sm2PrivateKey $sk;
    private \Xhsm\Sm2PublicKey $pk;

    public function __construct(
        string $privateKeyMaterial,
        string $publicKeyMaterial,
        string $encoding = 'BASE64'
    ) {
        $enc = strtoupper($encoding);
        $this->sk = self::importSk($privateKeyMaterial, $enc);
        $this->pk = self::importPk($publicKeyMaterial, $enc);
    }

    public function sign(string $body): string
    {
        return $this->sk->sign($body, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    public function verify(string $body, string $sig): bool
    {
        return $this->pk->verify($body, $sig, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    private static function importSk(string $material, string $encoding): \Xhsm\Sm2PrivateKey
    {
        return match ($encoding) {
            'HEX' => \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $material),
            'BINARY' => \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::BINARY, $material),
            'BASE64' => \Xhsm\Sm2PrivateKey::import(
                \Xhsm\Encoding::BINARY,
                self::b64($material)
            ),
            default => throw new \InvalidArgumentException('encoding must be HEX, BINARY, or BASE64'),
        };
    }

    private static function importPk(string $material, string $encoding): \Xhsm\Sm2PublicKey
    {
        return match ($encoding) {
            'HEX' => \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $material),
            'BINARY' => \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::BINARY, $material),
            'BASE64' => \Xhsm\Sm2PublicKey::import(
                \Xhsm\Encoding::BINARY,
                self::b64($material)
            ),
            default => throw new \InvalidArgumentException('encoding must be HEX, BINARY, or BASE64'),
        };
    }

    private static function b64(string $material): string
    {
        $raw = base64_decode($material, true);
        if ($raw === false || $raw === '') {
            throw new \InvalidArgumentException('invalid Base64 key material');
        }
        return $raw;
    }
}
