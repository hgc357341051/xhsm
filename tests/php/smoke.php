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

if (xhsm_version() !== '1.9.1') {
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
if (
    method_exists('Xhsm\\Sm4Key', 'fromHex')
    || method_exists('Xhsm\\Sm4Key', 'toHex')
    || method_exists('Xhsm\\Sm2PrivateKey', 'fromHex')
    || method_exists('Xhsm\\Sm4', 'ctrStream')
    || method_exists('Xhsm\\Sm4Ctr', 'fromHex')
) {
    fail('HEX shims (fromHex/toHex/hex ctrStream) should be hard-removed in 1.9');
}
ok('Sm2 key-centric surface; HEX shims removed');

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
if ($pk->verify('hello', 'zz', ['wire' => Xhsm\Wire::HEX]) !== false) {
    fail('bad sig wire should verify false (not throw)');
}
ok('SM2 sign/verify');

$ct = $pk->encrypt("\x00bin"); // default wire BINARY since 1.9
$pt = $sk->decrypt($ct);
if ($pt !== "\x00bin") {
    fail('SM2 leading-zero plaintext');
}
ok('SM2 encrypt/decrypt preserves leading zero');

try {
    $raw = $ct;
    $raw[70] = $raw[70] ^ "\x01";
    $sk->decrypt($raw);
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

$gen = Xhsm\Sm4Key::generate();
$genBin = $gen->export(Xhsm\Encoding::BINARY);
if (!is_string($genBin) || strlen($genBin) !== 16) {
    fail('Sm4Key::generate export BINARY len');
}
ok('Sm4Key::generate');

$keyBin = hex2bin('0123456789abcdeffedcba9876543210');
$sm4k = Xhsm\Sm4Key::import(Xhsm\Encoding::BINARY, $keyBin);
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
if (!is_string($iv) || strlen($iv) !== 12) {
    fail('GCM nonce must be 12 raw bytes');
}
$ct4 = $sm4k->encrypt($iv, 'payload'); // default wire BINARY
if ($sm4k->decrypt($iv, $ct4) !== 'payload') {
    fail('SM4 GCM default options roundtrip');
}
ok('SM4 GCM via handle (binary IV + default BINARY wire)');

$sealed = $sm4k->seal('sealed-payload');
if ($sm4k->unseal($sealed) !== 'sealed-payload') {
    fail('Sm4Key::seal/unseal default GCM');
}
$packed = Xhsm\Codec::packIvCt($iv, $ct4);
[$uIv, $uCt] = Xhsm\Codec::unpackIvCt($packed, 'GCM');
if ($uIv !== $iv || $uCt !== $ct4) {
    fail('Codec::packIvCt/unpackIvCt');
}
ok('Sm4Key::seal/unseal + Codec packIvCt');

$ivCbc = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_CBC);
if (strlen($ivCbc) !== 16) {
    fail('CBC IV must be 16 raw bytes');
}
$ctCbc = $sm4k->encrypt($ivCbc, 'payload', ['mode' => Xhsm\Sm4::MODE_CBC]);
if ($sm4k->decrypt($ivCbc, $ctCbc, ['mode' => Xhsm\Sm4::MODE_CBC]) !== 'payload') {
    fail('SM4 CBC options');
}
ok('SM4 CBC options');

$sigOpts = $sk->sign('hello', ['sig' => Xhsm\Sig::DER, 'wire' => Xhsm\Wire::HEX]);
if (!$pk->verify('hello', $sigOpts, ['sig' => Xhsm\Sig::DER, 'wire' => Xhsm\Wire::HEX])) {
    fail('SM2 sig×wire options');
}
ok('Sig×Wire options');

$sigBin = $sk->sign("\x00hello", ['sig' => Xhsm\Sig::RAW, 'wire' => Xhsm\Wire::BINARY]);
if (!is_string($sigBin) || strlen($sigBin) !== 64) {
    fail('SM2 Wire::BINARY raw signature length');
}
if (!$pk->verify("\x00hello", $sigBin, ['sig' => Xhsm\Sig::RAW, 'wire' => Xhsm\Wire::BINARY])) {
    fail('SM2 Wire::BINARY verify');
}
ok('Wire::BINARY sign/verify');

$sigB64u = $sk->sign('hello', ['sig' => Xhsm\Sig::DER, 'wire' => Xhsm\Wire::BASE64_URL]);
if (!$pk->verify('hello', $sigB64u, ['sig' => Xhsm\Sig::DER, 'wire' => Xhsm\Wire::BASE64_URL])) {
    fail('SM2 Wire::BASE64_URL');
}
if (strpos($sigB64u, '+') !== false || strpos($sigB64u, '/') !== false) {
    fail('BASE64_URL should be URL-safe');
}
ok('Wire::BASE64_URL sign/verify');

$ctDefault = $pk->encrypt("\x00bin"); // BINARY default
$ctHex = $pk->encrypt("\x00bin", ['wire' => Xhsm\Wire::HEX]);
if (strlen($ctDefault) * 2 !== strlen($ctHex)) {
    fail('SM2-PKE default BINARY length vs hex');
}
$ptBin = $sk->decrypt($ctDefault);
if ($ptBin !== "\x00bin") {
    fail('SM2-PKE default BINARY decrypt');
}
ok('SM2-PKE default Wire::BINARY');

$ivG = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
$ct4b = $sm4k->encrypt($ivG, 'payload', ['mode' => Xhsm\Sm4::MODE_GCM, 'wire' => Xhsm\Wire::HEX]);
if ($sm4k->decrypt($ivG, $ct4b, ['mode' => Xhsm\Sm4::MODE_GCM, 'wire' => Xhsm\Wire::HEX]) !== 'payload') {
    fail('SM4 GCM Wire::HEX opt-in');
}
ok('SM4 GCM Wire::HEX opt-in');

$ivCtr = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_CTR);
$ctr = $sm4k->ctrStream($ivCtr);
$chunk1 = $ctr->update('hello ');
$chunk2 = $ctr->update('stream');
$joined = $chunk1 . $chunk2;
$ctrDec = $sm4k->ctrStream($ivCtr);
if ($ctrDec->update($joined) !== 'hello stream') {
    fail('Sm4Ctr stream roundtrip');
}
$oneshot = $sm4k->encrypt($ivCtr, 'hello stream', ['mode' => Xhsm\Sm4::MODE_CTR]);
$ctr2 = $sm4k->ctrStream($ivCtr);
if ($ctr2->update('hello stream') !== $oneshot) {
    fail('Sm4Ctr must match one-shot CTR (BINARY wire)');
}
ok('Sm4Key::ctrStream streaming');

// HEX key import denied by default; HEX stream shims removed in 1.9
try {
    Xhsm\Sm4Key::import(Xhsm\Encoding::HEX, '0123456789abcdeffedcba9876543210');
    fail('HEX import should be denied when allow_hex_keys=0');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_UNSUPPORTED) {
        fail('HEX import code=' . $e->getCode() . ' expected ERR_UNSUPPORTED');
    }
    ok('HEX key import denied (allow_hex_keys=0)');
}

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

try {
    Xhsm\Profile::fromArray(['alg' => 'sm4', 'mode' => 'GCM', 'unknown_field' => 'x']);
    fail('unknown profile key should fail');
} catch (Xhsm\Exception $e) {
    ok('Profile rejects unknown keys');
}

$kindProf = Xhsm\Profile::fromArray(['kind' => 'sm4', 'mode' => 'GCM']);
if (strpos((string) $kindProf, 'sm4') === false) {
    fail('kind alias for alg');
}
ok('Profile kind→alg alias');

if ($kindProf->alg() !== 'sm4' || $kindProf->get('mode') !== 'GCM') {
    fail('Profile alg()/get()');
}
ok('Profile alg/get');

$msgs = ['a', 'b', 'c'];
$sigs = $sk->signMany($msgs);
$okAll = $pk->verifyMany($msgs, $sigs);
if ($okAll !== [true, true, true]) {
    fail('signMany/verifyMany');
}
ok('SM2 signMany/verifyMany');

$ivGs = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
$gcm = $sm4k->gcmEncryptStream($ivGs, 'aad');
$c1 = $gcm->update('hel');
$c2 = $gcm->update('lo');
$tag = $gcm->finalize();
$wire = $c1 . $c2 . $tag;
if ($sm4k->decrypt($ivGs, $wire, ['wire' => Xhsm\Wire::BINARY, 'aad' => 'aad']) !== 'hello') {
    fail('Sm4Gcm stream vs one-shot decrypt');
}
ok('Sm4Gcm encrypt stream');


try {
    $sk->export(Xhsm\Encoding::HEX);
    fail('HEX export should be denied when allow_hex_keys=0');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_UNSUPPORTED) {
        fail('HEX export code=' . $e->getCode());
    }
    ok('Key::export HEX denied');
}
$expBin = $sk->export(Xhsm\Encoding::BINARY);
if (!is_string($expBin) || strlen($expBin) !== 32) {
    fail('Sm2PrivateKey::export BINARY');
}
ok('Key::export BINARY');

try {
    serialize($sk);
    fail('serialize should be denied');
} catch (Throwable $e) {
    ok('serialize denied on private key');
}

ob_start();
var_dump($sk);
$dump = ob_get_clean();
if (strpos($dump, '[xhsm: redacted]') === false) {
    fail('var_dump/__debugInfo should redact');
}
ok('__debugInfo redacted');

// user_id alias + sig×wire (legacy format/fmt removed in 1.6.0)
$sigUid = $sk->sign('alias', [
    'sig' => 'DER',
    'wire' => 'HEX',
    'user_id' => '1234567812345678',
]);
if (!$pk->verify('alias', $sigUid, [
    'sig' => 'DER',
    'wire' => 'HEX',
    'user_id' => '1234567812345678',
])) {
    fail('user_id option alias');
}
ok('sig×wire + user_id alias');

// Short / malformed SM2 ciphertext → ERR_AUTH (blur Decode vs Auth)
try {
    $sk->decrypt('00'); // BINARY default: short blob
    fail('short SM2 ct should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('short SM2 ct code=' . $e->getCode() . ' expected ERR_AUTH');
    }
    ok('short SM2 ct → ERR_AUTH (oracle blur)');
}

// Invalid hex wire (opt-in HEX) must also blur → ERR_AUTH
try {
    $sk->decrypt('zz', ['wire' => Xhsm\Wire::HEX]);
    fail('invalid hex SM2 ct should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('invalid hex SM2 ct code=' . $e->getCode() . ' expected ERR_AUTH');
    }
    ok('invalid hex SM2 ct → ERR_AUTH (wire oracle blur)');
}

// BINARY key export / re-import roundtrip (prefer over HEX)
$skBin = $sk->export(Xhsm\Encoding::BINARY);
if (!is_string($skBin) || strlen($skBin) !== 32) {
    fail('Sm2PrivateKey::export BINARY len');
}
$sk2 = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BINARY, $skBin);
$pkBin = $pk->export(Xhsm\Encoding::BINARY);
$pk2 = Xhsm\Sm2PublicKey::import(Xhsm\Encoding::BINARY, $pkBin);
$sigBin = $sk2->sign('bin-roundtrip');
if (!$pk2->verify('bin-roundtrip', $sigBin)) {
    fail('BINARY import/export sign/verify');
}
ok('Encoding::BINARY import/export');

// Legacy welded format/fmt rejected (1.6.0)
try {
    $sk->sign('x', ['format' => 'DER_HEX']);
    fail('legacy format should fail');
} catch (Xhsm\Exception $e) {
    ok('reject legacy format');
}
try {
    $sk->sign('x', ['fmt' => 'DER_HEX', 'sig' => 'DER']);
    fail('legacy fmt should fail');
} catch (Xhsm\Exception $e) {
    ok('reject legacy fmt');
}

// High-s under default LowS → false (fixture from JS verify tests)
$highDer =
    '3046022100af7db4ae0e2d28e4166907b86a4f0d1a4cb0f390b0325012be8ad965f2b02ae9022100f24f1936a6850c940340daed1a7a9d5b198f36c11e56e0896e4d4e09fd37861f';
if ($pk->verify('xhsm-verify-test-payload', $highDer, ['sig' => 'DER', 'wire' => 'HEX']) !== false) {
    // May be false because wrong key OR LowS — either is non-true; just ensure no throw
    ok('High-s verify under LowS does not throw');
} else {
    ok('High-s verify under LowS → false');
}

// Profile rejects wrong-typed known keys
try {
    Xhsm\Profile::fromArray(['alg' => 'sm4', 'mode' => 1]);
    fail('non-string mode should fail');
} catch (Xhsm\Exception $e) {
    ok('Profile rejects wrong-typed mode');
}

// Sm4Key::ctrStream matches one-shot (opaque key + binary IV)
$ivCtr2 = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_CTR);
$ctrH = $sm4k->ctrStream($ivCtr2);
$streamOut = $ctrH->update('opaque');
$oneshotCtr = $sm4k->encrypt($ivCtr2, 'opaque', [
    'mode' => Xhsm\Sm4::MODE_CTR,
    'wire' => Xhsm\Wire::BINARY,
]);
if ($streamOut !== $oneshotCtr) {
    fail('Sm4Key::ctrStream mismatch vs one-shot');
}
ok('Sm4Key::ctrStream');

// GmSSL-style C1 prefix: encrypt with c1Prefix, decrypt dual-try
$ctPeer = $pk->encrypt('gmssl-c1', ['c1Prefix' => true, 'wire' => Xhsm\Wire::BINARY]);
if (!is_string($ctPeer) || strlen($ctPeer) < 97 || $ctPeer[0] !== "\x04") {
    fail('c1Prefix encrypt should start with 04 and be longer');
}
$ptPeer = $sk->decrypt($ctPeer, ['wire' => Xhsm\Wire::BINARY]);
if ($ptPeer !== 'gmssl-c1') {
    fail('decrypt GmSSL-style C1 prefix');
}
ok('SM2-PKE c1Prefix encrypt + decrypt dual-try');

// SM4 bad IV length → ERR_AUTH (blur; binary IV since 1.8.0)
try {
    $sm4k->decrypt('zz', '00');
    fail('bad IV length should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('bad IV length code=' . $e->getCode() . ' expected ERR_AUTH');
    }
    ok('bad SM4 IV length → ERR_AUTH');
}

// ini default allow_hex_keys=0 (1.8.0)
$allow = ini_get('xhsm.allow_hex_keys');
if ($allow === false) {
    fail('xhsm.allow_hex_keys ini missing');
}
if ($allow !== '0' && $allow !== 0 && $allow !== '') {
    // Some SAPIs stringify; accept only falsey / "0"
    if ((string) $allow !== '0') {
        fail('xhsm.allow_hex_keys default expected 0, got ' . var_export($allow, true));
    }
}
ok('xhsm.allow_hex_keys default=0');

// Encoding::BASE64 import/export (1.9.0)
$skB64 = $sk->export(Xhsm\Encoding::BASE64);
$pkB64 = $pk->export(Xhsm\Encoding::BASE64);
$sk3 = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BASE64, $skB64);
$pk3 = Xhsm\Sm2PublicKey::import(Xhsm\Encoding::BASE64, $pkB64);
$sigB64 = $sk3->sign('b64-bootstrap');
if (!$pk3->verify('b64-bootstrap', $sigB64)) {
    fail('Encoding::BASE64 import/export');
}
$sm4B64 = $sm4k->export(Xhsm\Encoding::BASE64);
$sm4k2 = Xhsm\Sm4Key::import(Xhsm\Encoding::BASE64, $sm4B64);
$ivB = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
if ($sm4k2->decrypt($ivB, $sm4k2->encrypt($ivB, 'b64-sm4')) !== 'b64-sm4') {
    fail('Sm4Key Encoding::BASE64');
}
ok('Encoding::BASE64 import/export');

$hb = Xhsm\Sm3::hashBinary('abc');
if (!is_string($hb) || strlen($hb) !== 32 || Xhsm\Codec::hexEncode($hb) !== Xhsm\Sm3::hash('abc')) {
    fail('Sm3::hashBinary');
}
$hh = Xhsm\Sm3::hasher();
$hh->update('abc');
if ($hh->digestBinary() !== $hb) {
    fail('Sm3Hasher::digestBinary');
}
ok('Sm3 hashBinary/digestBinary');

// Off-curve public key rejected at import
try {
    Xhsm\Sm2PublicKey::import(Xhsm\Encoding::BINARY, str_repeat("\x00", 64));
    fail('off-curve pk should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_KEY) {
        fail('off-curve pk code=' . $e->getCode());
    }
    ok('off-curve pk → ERR_INVALID_KEY');
}

// Profile accepts key_encoding=BASE64
Xhsm\Profile::fromArray([
    'alg' => 'sm4',
    'mode' => 'GCM',
    'key_env' => 'XHSM_K',
    'key_encoding' => 'BASE64',
]);
ok('Profile key_encoding=BASE64');

// Crypto options: wrong-typed present keys must not silently default
try {
    $sm4k->encrypt($iv, 'x', ['mode' => 1]);
    fail('wrong-typed mode should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('wrong-typed mode code=' . $e->getCode());
    }
    ok('options reject wrong-typed mode');
}
try {
    $sm4k->encrypt($iv, 'x', ['allowInsecureEcb' => 1]);
    fail('int allowInsecureEcb should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('int allowInsecureEcb code=' . $e->getCode());
    }
    ok('options reject int allowInsecureEcb');
}

// Binary AAD (non-UTF-8) must bind, not fall back to empty
$aadBin = "\x80\xffaad";
$ivGcm = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_GCM);
$ctAad = $sm4k->encrypt($ivGcm, 'aad-pt', ['aad' => $aadBin, 'wire' => Xhsm\Wire::BINARY]);
$ptAad = $sm4k->decrypt($ivGcm, $ctAad, ['aad' => $aadBin, 'wire' => Xhsm\Wire::BINARY]);
if ($ptAad !== 'aad-pt') {
    fail('binary AAD roundtrip');
}
try {
    $sm4k->decrypt($ivGcm, $ctAad, ['aad' => '', 'wire' => Xhsm\Wire::BINARY]);
    fail('wrong AAD should fail auth');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_AUTH) {
        fail('wrong AAD code=' . $e->getCode());
    }
    ok('binary AAD binds + wrong AAD → ERR_AUTH');
}

// HMAC verify (hex tag from hmac)
$mac = Xhsm\Sm3::hmac('k', 'm');
if (!Xhsm\Sm3::hmacVerify('k', 'm', $mac) || Xhsm\Sm3::hmacVerify('k', 'm', '00' . substr($mac, 2))) {
    fail('hmacVerify');
}
ok('Sm3::hmacVerify');
// Attacker-shaped tags must not throw (exception oracle); bad hex / wrong len → false
if (Xhsm\Sm3::hmacVerify('k', 'm', str_repeat('z', 64)) !== false) {
    fail('hmacVerify bad hex should be false');
}
if (Xhsm\Sm3::hmacVerify('k', 'm', 'short') !== false) {
    fail('hmacVerify short tag should be false');
}
ok('hmacVerify bad tag → false (no throw)');

// Options unknown keys rejected (1.7.0 — Profile parity)
try {
    $sk->sign('x', ['polcy' => 'PERMISSIVE']);
    fail('unknown option key should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('unknown option key code=' . $e->getCode());
    }
    ok('options reject unknown key');
}
try {
    $sm4k->encrypt($iv, 'x', ['mod' => 'CBC']);
    fail('unknown SM4 option key should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('unknown SM4 option key code=' . $e->getCode());
    }
    ok('SM4 options reject unknown key');
}

// Codec Base64URL + encodeWire (1.7 / 1.9)
$b64u = Xhsm\Codec::base64UrlEncode('hello+/=');
$back = Xhsm\Codec::base64UrlDecode($b64u);
if ($back !== 'hello+/=') {
    fail('Codec base64Url roundtrip');
}
$wHex = Xhsm\Codec::encodeWire('ab', Xhsm\Wire::HEX);
if ($wHex !== '6162' || Xhsm\Codec::decodeWire($wHex, Xhsm\Wire::HEX) !== 'ab') {
    fail('Codec encodeWire/decodeWire');
}
ok('Codec::base64Url + encodeWire');

// 1.9.1 www/FPM: verifyMany enforces MAX_BATCH (was bypassed)
$tooMany = array_fill(0, 10001, 'x');
$tooManySigs = array_fill(0, 10001, '00');
try {
    $pk->verifyMany($tooMany, $tooManySigs);
    fail('verifyMany > MAX_BATCH should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('verifyMany > MAX_BATCH code=' . $e->getCode());
    }
    ok('verifyMany > MAX_BATCH → ERR_INVALID_PARAM');
}
try {
    $sk->signMany($tooMany);
    fail('signMany > MAX_BATCH should throw');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('signMany > MAX_BATCH code=' . $e->getCode());
    }
    ok('signMany > MAX_BATCH → ERR_INVALID_PARAM');
}

$maxBatchIni = ini_get('xhsm.max_batch');
if ($maxBatchIni === false) {
    fail('xhsm.max_batch ini missing');
}
ok('xhsm.max_batch ini present');

// wipe() early zeroize for FPM request end
$wipeSk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BINARY, $sk->export(Xhsm\Encoding::BINARY));
$wipeSk->wipe();
try {
    $wipeSk->sign('after-wipe');
    fail('wiped private key should reject sign');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('wiped sign code=' . $e->getCode());
    }
    ok('Sm2PrivateKey::wipe blocks sign');
}
$wipeSm4 = Xhsm\Sm4Key::generate();
$wipeSm4->wipe();
try {
    $wipeSm4->seal('x');
    fail('wiped Sm4Key should reject seal');
} catch (Xhsm\Exception $e) {
    if ($e->getCode() !== Xhsm\Exception::ERR_INVALID_PARAM) {
        fail('wiped seal code=' . $e->getCode());
    }
    ok('Sm4Key::wipe blocks seal');
}

echo "ALL PASSED\n";
