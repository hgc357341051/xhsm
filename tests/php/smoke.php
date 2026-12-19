<?php
/**
 * Minimal 0.2 smoke test. Load with:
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

if (xhsm_version() !== '0.2.7') {
    fail('unexpected version: ' . xhsm_version());
}
ok('version ' . xhsm_version());

if (class_exists('Xhsm\\Signature') || class_exists('Xhsm\\Scenario\\Finance') || class_exists('Xhsm\\Sm9')) {
    fail('deleted classes still registered');
}
ok('Signature/Scenario/Sm9 absent');

$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair['private_key'];
$pk = $pair['public_key'];
if (strlen($sk) !== 64 || strlen($pk) !== 130) {
    fail('key lengths');
}

$sig = Xhsm\Sm2::sign($sk, 'hello', Xhsm\Format::DER_HEX);
if (!Xhsm\Sm2::verify($pk, 'hello', $sig, Xhsm\Format::DER_HEX)) {
    fail('DER_HEX verify');
}
if (Xhsm\Sm2::verify($pk, 'hello!', $sig, Xhsm\Format::DER_HEX) !== false) {
    fail('bad message should verify false (not throw)');
}
ok('SM2 sign/verify');

if (Xhsm\Sm4::MODE_GCM !== 'GCM' || Xhsm\Sm2::CIPHER_C1C3C2 !== 'C1C3C2') {
    fail('mode/cipher class constants missing');
}
if (Xhsm\Format::DER_BASE64 !== 'DER_BASE64' || Xhsm\Format::RAW_BASE64 !== 'RAW_BASE64') {
    fail('Format BASE64 constants mangled');
}
ok('Sm4/Sm2/Format mode constants');

$ct = Xhsm\Sm2::encrypt($pk, "\x00bin");
$pt = Xhsm\Sm2::decrypt($sk, $ct);
if ($pt !== "\x00bin") {
    fail('SM2 leading-zero plaintext');
}
ok('SM2 encrypt/decrypt preserves leading zero');

try {
    $bad = $ct;
    // Flip a C3 byte (offset 70 in C1C3C2).
    $raw = hex2bin($bad);
    $raw[70] = $raw[70] ^ "\x01";
    Xhsm\Sm2::decrypt($sk, bin2hex($raw));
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

$key = '0123456789abcdeffedcba9876543210';
$iv = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_CBC);
$ct4 = Xhsm\Sm4::encrypt($key, $iv, 'payload', Xhsm\Sm4::MODE_CBC);
if (Xhsm\Sm4::decrypt($key, $iv, $ct4, Xhsm\Sm4::MODE_CBC) !== 'payload') {
    fail('SM4 CBC roundtrip');
}
ok('SM4 CBC');

$handles = Xhsm\Sm2::generateKeyPairHandles();
$hsk = $handles->getPrivateKey();
$hpk = $handles->getPublicKey();
if ((string) $hsk !== '[xhsm: redacted]') {
    fail('private key handle should redact __toString');
}
$hsig = $hsk->sign('handle-test');
if (!$hpk->verify('handle-test', $hsig)) {
    fail('opaque key sign/verify');
}
$sm4k = Xhsm\Sm4Key::fromHex($key);
$giv = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_GCM);
$hct = $sm4k->encrypt($giv, 'gcm-payload', Xhsm\Sm4::MODE_GCM);
if ($sm4k->decrypt($giv, $hct, Xhsm\Sm4::MODE_GCM) !== 'gcm-payload') {
    fail('Sm4Key handle GCM');
}
ok('opaque key handles');

$ctOpts = Xhsm\Sm4::encryptWithOptions($key, $iv, 'payload', ['mode' => Xhsm\Sm4::MODE_CBC]);
if (Xhsm\Sm4::decryptWithOptions($key, $iv, $ctOpts, ['mode' => Xhsm\Sm4::MODE_CBC]) !== 'payload') {
    fail('SM4 options array');
}
$sigOpts = Xhsm\Sm2::signWithOptions($sk, 'hello', ['fmt' => Xhsm\Format::DER_HEX]);
if (!Xhsm\Sm2::verifyWithOptions($pk, 'hello', $sigOpts, ['fmt' => Xhsm\Format::DER_HEX])) {
    fail('SM2 options array');
}
ok('Options arrays');

try {
    Xhsm\Sm4::encrypt($key, '', 'x', 'ECB');
    fail('ECB should require allowInsecureEcb');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('ECB policy code=' . $e->getCode());
    }
    ok('SM4 ECB rejected by default');
}

echo "ALL PASSED\n";
