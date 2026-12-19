<?php
declare(strict_types=1);
/** xhsm 1.0 Symfony-shaped thin helper. */
final class XhsmSigner
{
    public function __construct(
        private readonly string $privateKeyHex,
        private readonly string $publicKeyHex,
    ) {}

    public function sign(string $body): string
    {
        return \Xhsm\Sm2PrivateKey::import('HEX', $this->privateKeyHex)->sign($body, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }

    public function verify(string $body, string $sig): bool
    {
        return \Xhsm\Sm2PublicKey::import('HEX', $this->publicKeyHex)->verify($body, $sig, [
            'sig' => \Xhsm\Sig::DER,
            'wire' => \Xhsm\Wire::HEX,
        ]);
    }
}
