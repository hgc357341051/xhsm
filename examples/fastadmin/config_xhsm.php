<?php

declare(strict_types=1);

/**
 * FastAdmin / ThinkPHP5-style sample.
 *
 * Place as application/extra/xhsm.php (or addon extra).
 * Named profiles — validate with Xhsm\Profile::fromArray (unknown keys rejected).
 * Secrets: getenv / .env — never commit real keys.
 *
 * key_encoding:
 * - HEX (default) — needs xhsm.allow_hex_keys=1
 * - BASE64 — Base64 of raw key bytes; works with allow_hex_keys=0
 * - BINARY — raw bytes in env (prefer BASE64 for .env files)
 */

return [
    'default_profile' => 'api_body_gcm',

    'profiles' => [
        'api_body_gcm' => [
            'alg'           => 'sm4',
            'mode'          => 'GCM',
            'key_env'       => 'XHSM_API_SM4_KEY',
            'key_encoding'  => 'HEX', // switch to BASE64 for hardened prod
            'aad'           => '',
        ],

        'payment_raw_hex' => [
            'alg'           => 'sm2_sign',
            'sig'           => 'RAW',
            'wire'          => 'HEX',
            'policy'        => 'LOW_S',
            'user_id'       => '1234567812345678',
            'sk_env'        => 'XHSM_PAY_SM2_SK',
            'pk_env'        => 'XHSM_PAY_SM2_PK',
            'key_encoding'  => 'HEX',
        ],

        'miniprogram_der_b64' => [
            'alg'           => 'sm2_sign',
            'sig'           => 'DER',
            'wire'          => 'BASE64',
            'user_id'       => '1234567812345678',
            'sk_env'        => 'XHSM_MP_SM2_SK',
            'pk_env'        => 'XHSM_MP_SM2_PK',
            'key_encoding'  => 'HEX',
        ],

        'sm2_field' => [
            'alg'           => 'sm2_pke',
            'mode'          => 'C1C3C2',
            'sk_env'        => 'XHSM_FIELD_SM2_SK',
            'pk_env'        => 'XHSM_FIELD_SM2_PK',
            'key_encoding'  => 'HEX',
            // 'c1Prefix'   => true, // encrypt toward GmSSL/Tongsuo 65B C1 peers
        ],
    ],
];
