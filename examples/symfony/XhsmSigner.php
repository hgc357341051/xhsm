<?php
declare(strict_types=1);

/**
 * Symfony-shaped thin helper — import hex once at construct; hold opaque handles only.
 * Prefer this pattern over per-request hex args in long-lived workers.
 */
final class XhsmSigner
{
    private \Xhsm\Sm2PrivateKey $sk;
    private \Xhsm\Sm2PublicKey $pk;

    public function __construct(string $privateKeyHex, string $publicKeyHex)
    {
        $this->sk = \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $privateKeyHex);
        $this->pk = \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $publicKeyHex);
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
}
