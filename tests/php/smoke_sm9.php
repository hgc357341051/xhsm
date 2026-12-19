<?php
/**
 * SM9 smoke (Cargo feature `sm9` required).
 *   cargo build -p xhsm --release --features sm9
 *   php -d extension=./target/release/libxhsm.so tests/php/smoke_sm9.php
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

if (!class_exists('Xhsm\\Sm9')) {
    fail('Xhsm\\Sm9 missing — rebuild with --features sm9');
}
ok('Sm9 class present');

$id = 'alice@example.com';
$msg = "hello SM9\0";

$signPair = Xhsm\Sm9::generateSignMasterKeyPair();
$msk = $signPair->getPrivateKey();
$mpk = $signPair->getPublicKey();
if ((string) $msk !== '[xhsm: redacted]') {
    fail('master private key should redact');
}
$usk = $msk->extractSignUserKey($id);
$sig = $usk->sign($msg, $mpk);
if (!$mpk->verify($id, $msg, $sig)) {
    fail('SM9 sign/verify');
}
if ($mpk->verify($id, 'tampered', $sig) !== false) {
    fail('bad message should verify false');
}
if ($mpk->verify('bob@example.com', $msg, $sig) !== false) {
    fail('wrong id should verify false');
}
ok('SM9 sign/verify');

$sigBin = $usk->sign($msg, $mpk, ['wire' => Xhsm\Wire::BINARY]);
if (!$mpk->verify($id, $msg, $sigBin, ['wire' => Xhsm\Wire::BINARY])) {
    fail('SM9 Wire::BINARY sign/verify');
}
ok('SM9 Wire::BINARY');

$encPair = Xhsm\Sm9::generateEncMasterKeyPair();
$emsk = $encPair->getPrivateKey();
$empk = $encPair->getPublicKey();
$eusk = $emsk->extractEncUserKey($id);
$pt = "payload\0bin";
$ct = $empk->encrypt($id, $pt);
$out = $eusk->decrypt($id, $ct);
if ($out !== $pt) {
    fail('SM9 encrypt/decrypt');
}
ok('SM9 encrypt/decrypt');

try {
    // Default wire BINARY since 1.9.0
    $raw = $ct;
    $raw[strlen($raw) - 1] = $raw[strlen($raw) - 1] ^ "\x01";
    $eusk->decrypt($id, $raw);
    fail('expected SM9 auth error');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('SM9 tamper code=' . $e->getCode());
    }
    ok('SM9 tamper → ERR_AUTH');
}

try {
    $eusk->decrypt($id, '00');
    fail('expected SM9 short CT auth');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('SM9 short CT code=' . $e->getCode());
    }
    ok('SM9 short CT → ERR_AUTH');
}

try {
    $msk->extractSignUserKey('');
    fail('expected empty id reject');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('empty id code=' . $e->getCode());
    }
    ok('empty id → ERR_INVALID_PARAM');
}

$bin = $msk->export(Xhsm\Encoding::BINARY);
$again = Xhsm\Sm9MasterPrivateKey::import(Xhsm\Encoding::BINARY, $bin);
$usk2 = $again->extractSignUserKey($id);
$sig2 = $usk2->sign($msg, $mpk);
if (!$mpk->verify($id, $msg, $sig2)) {
    fail('BINARY import roundtrip');
}
ok('BINARY import/export');

echo "ALL SM9 PASSED\n";
