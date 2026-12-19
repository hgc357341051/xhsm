<?php

declare(strict_types=1);

// Copy to config/xhsm.php in a webman app (or merge into your config tree).
// Import hex → opaque handles once at worker boot; do not key caches by hex.
return [
    'private_key_hex' => getenv('XHSM_SK') ?: '',
    'public_key_hex' => getenv('XHSM_PK') ?: '',
    'default_sig' => 'DER',
    'default_wire' => 'HEX',
];
