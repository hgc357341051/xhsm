<?php
/**
 * Minimal 1.0 smoke test. Load with:
 *   php -d extension=./target/debug/libxhsm.so tests/php/smoke.php
 * Never prints private keys.
 */

function fail(string $msg): void
{
    fwrite(STDERR, "FAIL: $msg\n");
    exit(1);
}

function ok(string $msg): void
{
    echo "OK: $msg\n";
}

if (!extension_loaded('xhsm')) {
    fail('xhsm extension not loaded');
}

if (xhsm_version() !== '1.0.0') {
    fail('unexpected version: ' . xhsm_version());
}
ok('version ' . xhsm_version());

if (class_exists('Xhsm\\Signature') || class_exists('Xhsm\\Scenario\\Finance') || class_exists('Xhsm\\Sm9') || class_exists('Xhsm\\Format')) {
    fail('deleted classes still registered');
}
ok('Signature/Scenario/Sm9/Format absent');

if (!method_exists('Xhsm\\Sm2', 'generateKeyPair') || method_exists('Xhsm\\Sm2', 'sign')) {
    fail('Sm2 static surface wrong (expect generateKeyPair only for crypto)');
}
ok('Sm2 key-centric surface');

$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair->getPrivateKey();
$pk = $pair->getPublicKey();
if ((string) $sk !== '[xhsm: redacted]') {
    fail('private key handle should redact __toString');
}

$sig = $sk->sign('hello');
if (!$pk->verify('hello', $sig)) {
    fail('default Der+Hex sign/verify');
}
if ($pk->verify('hello!', $sig) !== false) {
    fail('bad message should verify false (not throw)');
}
ok('SM2 sign/verify');

$ct = $pk->encrypt("\x00bin");
$pt = $sk->decrypt($ct);
if ($pt !== "\x00bin") {
    fail('SM2 leading-zero plaintext');
}
ok('SM2 encrypt/decrypt preserves leading zero');

try {
    $raw = hex2bin($ct);
    $raw[70] = $raw[70] ^ "\x01";
    $sk->decrypt(bin2hex($raw));
    fail('expected C3 auth error');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('C3 tamper code=' . $e->getCode());
    }
    ok('SM2 C3 → ERR_AUTH');
}

if (Xhsm\Sm3::hash('abc') !== '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0') {
    fail('SM3 abc vector');
}
ok('SM3 abc');

$h = Xhsm\Sm3::hasher();
$h->update('ab');
$h->update('c');
if ($h->digest() !== Xhsm\Sm3::hash('abc')) {
    fail('Sm3Hasher incremental');
}
ok('Sm3Hasher incremental');

$keyHex = '0123456789abcdeffedcba9876543210';
$sm4k = Xhsm\Sm4Key::import('HEX', $keyHex);
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
$ct4 = $sm4k->encrypt($iv, 'payload');
if ($sm4k->decrypt($iv, $ct4) !== 'payload') {
    fail('SM4 GCM default options roundtrip');
}
ok('SM4 GCM via handle');

$ivCbc = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_CBC);
$ctCbc = $sm4k->encrypt($ivCbc, 'payload', ['mode' => Xhsm\Sm4::MODE_CBC]);
if ($sm4k->decrypt($ivCbc, $ctCbc, ['mode' => Xhsm\Sm4::MODE_CBC]) !== 'payload') {
    fail('SM4 CBC options');
}
ok('SM4 CBC options');

$sigOpts = $sk->sign('hello', ['sig' => Xhsm\Sig::Der, 'wire' => Xhsm\Wire::Hex]);
if (!$pk->verify('hello', $sigOpts, ['sig' => Xhsm\Sig::Der, 'wire' => Xhsm\Wire::Hex])) {
    fail('SM2 sig×wire options');
}
ok('Sig×Wire options');

$prof = Xhsm\Profile::fromArray([
    'alg' => 'sm4',
    'mode' => 'GCM',
    'key_env' => 'XHSM_API_KEY',
]);
if (strpos((string) $prof, 'sm4') === false) {
    fail('Profile::fromArray');
}
ok('Profile::fromArray');

try {
    Xhsm\Profile::fromArray(['alg' => 'sm4', 'mode' => 'ECB']);
    fail('ECB profile should require allowInsecureEcb');
} catch (Xhsm\Exception $e) {
    ok('Profile rejects insecure ECB');
}

echo "ALL PASSED\n";
