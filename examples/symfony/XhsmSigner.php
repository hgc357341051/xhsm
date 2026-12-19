<?php
declare(strict_types=1);

/** Symfony-shaped thin helper — caches opaque handles after first import. */
final class XhsmSigner
{
    private ?\Xhsm\Sm2PrivateKey $sk = null;
    private ?\Xhsm\Sm2PublicKey $pk = null;

    public function __construct(
        private readonly string $privateKeyHex,
        private readonly string $publicKeyHex,
    ) {}

    public function sign(string $body): string
    {
        $this->sk ??= \Xhsm\Sm2PrivateKey::import(\Xhsm\Encoding::HEX, $this->privateKeyHex);
        return $this->sk->sign($body, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    public function verify(string $body, string $sig): bool
    {
        $this->pk ??= \Xhsm\Sm2PublicKey::import(\Xhsm\Encoding::HEX, $this->publicKeyHex);
        return $this->pk->verify($body, $sig, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }
}
