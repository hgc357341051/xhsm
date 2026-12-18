<?php

declare(strict_types=1);

namespace App\Service;

/**
 * Copy as a thin autowired service. Keep secrets in env, not in the extension.
 */
final class XhsmSigner
{
    public function __construct(
        private readonly string $privateKeyHex,
        private readonly string $publicKeyHex,
    ) {
    }

    public function sign(string $body): string
    {
        return \Xhsm\Sm2::sign($this->privateKeyHex, $body, \Xhsm\Format::DER_HEX);
    }

    public function verify(string $body, string $sig): bool
    {
        return \Xhsm\Sm2::verify($this->publicKeyHex, $body, $sig, \Xhsm\Format::DER_HEX);
    }
}
