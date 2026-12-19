<?php

declare(strict_types=1);

/**
 * FastAdmin / ThinkPHP5-style sample.
 *
 * Place as:
 *   - application/extra/xhsm.php          (site-wide)
 *   - addons/<addon>/extra/xhsm.php       (per-addon; merge or load yourself)
 *
 * Named profiles replace old Scenario / Signature::register.
 * Secrets: prefer getenv / .env — never commit real keys.
 *
 * After copy, FastAdmin typically loads extra/*.php as config('xhsm').
 */

return [
    // Optional site default when callers omit the profile name.
    'default_profile' => 'api_body_gcm',

    'profiles' => [

        // API JSON body confidentiality (recommended).
        'api_body_gcm' => [
            'kind'    => 'sm4',
            'mode'    => 'GCM',           // Sm4::encrypt/decrypt mode
            'key_env' => 'XHSM_API_SM4_KEY', // 32 hex chars = 16 bytes
            // optional AAD: fixed binary string or empty
            'aad'     => '',
        ],

        // Payment-style SM2 sign/verify (old s3 / RAW_HEX).
        'payment_raw_hex' => [
            'kind'       => 'sm2_sign',
            'format'     => 'RAW_HEX',    // Xhsm\Format::RAW_HEX
            'user_id'    => '1234567812345678',
            'sk_env'     => 'XHSM_PAY_SM2_SK',
            'pk_env'     => 'XHSM_PAY_SM2_PK',
        ],

        // Mini program client verifies server signatures (old s4).
        'miniprogram_der_b64' => [
            'kind'       => 'sm2_sign',
            'format'     => 'DER_BASE64', // Xhsm\Format::DER_BASE64
            'user_id'    => '1234567812345678',
            'sk_env'     => 'XHSM_MP_SM2_SK',
            'pk_env'     => 'XHSM_MP_SM2_PK',
        ],

        // Optional: encrypt a single sensitive field with SM2-PKE (use sparingly).
        'sm2_field' => [
            'kind'    => 'sm2_pke',
            'mode'    => 'C1C3C2',        // C1 = 64B X||Y, NO 0x04 prefix
            'sk_env'  => 'XHSM_FIELD_SM2_SK',
            'pk_env'  => 'XHSM_FIELD_SM2_PK',
        ],
    ],
];
