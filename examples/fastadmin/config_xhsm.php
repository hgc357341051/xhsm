<?php

declare(strict_types=1);

/**
 * FastAdmin / ThinkPHP5-style sample.
 *
 * Place as application/extra/xhsm.php (or addon extra).
 * Named profiles — validate with Xhsm\Profile::fromArray (unknown keys rejected).
 * Secrets: getenv / .env — never commit real keys.
 */

return [
    'default_profile' => 'api_body_gcm',

    'profiles' => [
        'api_body_gcm' => [
            'alg'     => 'sm4',
            'mode'    => 'GCM',
            'key_env' => 'XHSM_API_SM4_KEY',
            'aad'     => '',
        ],

        'payment_raw_hex' => [
            'alg'     => 'sm2_sign',
            'sig'     => 'RAW',
            'wire'    => 'HEX',
            'policy'  => 'LOW_S',
            'user_id' => '1234567812345678',
            'sk_env'  => 'XHSM_PAY_SM2_SK',
            'pk_env'  => 'XHSM_PAY_SM2_PK',
        ],

        'miniprogram_der_b64' => [
            'alg'     => 'sm2_sign',
            'sig'     => 'DER',
            'wire'    => 'BASE64',
            'user_id' => '1234567812345678',
            'sk_env'  => 'XHSM_MP_SM2_SK',
            'pk_env'  => 'XHSM_MP_SM2_PK',
        ],

        'sm2_field' => [
            'alg'    => 'sm2_pke',
            'mode'   => 'C1C3C2',
            'sk_env' => 'XHSM_FIELD_SM2_SK',
            'pk_env' => 'XHSM_FIELD_SM2_PK',
        ],
    ],
];
