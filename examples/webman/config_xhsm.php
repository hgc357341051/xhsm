<?php

declare(strict_types=1);

// Copy to config/xhsm.php in a webman app (or merge into your config tree).
return [
    'private_key_hex' => getenv('XHSM_SK') ?: '',
    'public_key_hex' => getenv('XHSM_PK') ?: '',
    'default_format' => 'DER_HEX',
];
