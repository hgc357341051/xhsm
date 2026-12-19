// verify.test.js — 用 PHP xhsm 扩展生成的真实签名向量测试 verifySignature
//
// 入口：web.js（已注入 sm-crypto 的 sm2）
// 向量：./vectors.json（由 /tmp/gen_vectors.php 生成，PHP 自检 4 个 php_verify_* 均为 true）
//
// 测试用例：
//   1. 4 个 format（der-hex / raw-hex / der-base64 / raw-base64）各验一次正确签名 → 全部 true
//   2. 篡改 msg（data 末尾加 'x'）→ 4 个 format 全部 false
//   3. 篡改 sig（签名首字符改）→ 4 个 format 全部 false
//   4. 自定义 userId：用错误 userId '0000000000000000' 验签 → false（验证 userId 参与运算）
//   5. 非法 format 抛错（try/catch 断言抛 Error）
//
// 全部 pass 时 exit 0，有 fail 时 exit 1。末尾打印总结 `verify.test: N/N passed`。

const { verifySignature } = require('../web.js')
const vectors = require('./vectors.json')

const { public_key: PK, data } = vectors
const CASES = [
  { name: 'DER×HEX', key: 'der-hex', sig: 'DER', wire: 'HEX', body: vectors.der_hex },
  { name: 'RAW×HEX', key: 'raw-hex', sig: 'RAW', wire: 'HEX', body: vectors.raw_hex },
  { name: 'DER×BASE64', key: 'der-base64', sig: 'DER', wire: 'BASE64', body: vectors.der_base64 },
  { name: 'RAW×BASE64', key: 'raw-base64', sig: 'RAW', wire: 'BASE64', body: vectors.raw_base64 },
]
const SIGS = Object.fromEntries(CASES.map((c) => [c.key, c.body]))

let pass = 0
let fail = 0
const failures = []

function check(name, actual, expected) {
  const ok = actual === expected
  if (ok) {
    pass++
    console.log(`  [PASS] ${name}`)
  } else {
    fail++
    console.log(`  [FAIL] ${name}`)
    console.log(`         expected: ${JSON.stringify(expected)}`)
    console.log(`         actual:   ${JSON.stringify(actual)}`)
    failures.push(name)
  }
}

// 修改签名靠近末尾的一个 payload 字符（属 s 值的一部分），使其变为另一个同字母表字符。
// 选索引 len-8：s 是 DER/RAW 签名的最后一个字段，其"值"占末尾字节，
// 末尾 8 字符必然落在 s 值内（避开 DER 的 tag/length 头部、INTEGER tag 字节，
// 也避开 base64 末尾的 '=' padding），对 4 种 format 都能可靠改变 s → 验签失败。
// 注：sm-crypto 的 decodeDer 对 SEQUENCE/INTEGER tag 均不校验（只读 length），
// 故改首字符或中部 tag 字节不能保证 DER 验签失败。
function tamperPayloadChar(s) {
  const hexAlpha = '0123456789abcdef'
  const b64Alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  const isHex = /^[0-9a-f]+$/.test(s)
  const alpha = isHex ? hexAlpha : b64Alpha
  const idx = s.length - 8
  const orig = s[idx]
  let replacement = alpha[0]
  if (replacement === orig) replacement = alpha[1]
  return s.slice(0, idx) + replacement + s.slice(idx + 1)
}

console.log('===== verify.test 开始 =====')
console.log(`  publicKey: ${PK.slice(0, 16)}...(${PK.length} hex chars)`)
console.log(`  data: ${JSON.stringify(data)}`)

// ---------- 1. 4 个 sig×wire 正确签名验签 → true ----------
console.log('--- 4 个 sig×wire 正确签名验签 → true ---')
for (const c of CASES) {
  const ok = verifySignature(data, c.body, PK, { sig: c.sig, wire: c.wire })
  check(`正确签名 ${c.name} → true`, ok, true)
}

// ---------- 2. 篡改 msg（末尾加 'x'）→ 4 个编码全部 false ----------
console.log('--- 篡改 msg（data 末尾加 "x"）→ 4 个编码全部 false ---')
const tamperedMsg = data + 'x'
for (const c of CASES) {
  const ok = verifySignature(tamperedMsg, c.body, PK, { sig: c.sig, wire: c.wire })
  check(`篡改 msg ${c.name} → false`, ok, false)
}

// ---------- 3. 篡改 sig（修改签名 s 值字节）→ 4 个 format 全部 false ----------
// 说明：sm-crypto 的 decodeDer 对外层 SEQUENCE tag 与 INTEGER tag 均不校验（只读 length），
// 仅改"首字符"或中部 tag 字节不会改变解析出的 r/s，DER 仍会验过。
// 因此改为修改签名末尾 s 值内的一个字符（见 tamperPayloadChar），对 4 种 format 都能可靠
// 改变 s → 验签失败；同时避开 base64 末尾的 '=' padding。
console.log('--- 篡改 sig（修改签名末尾 s 值字节）→ 4 个编码全部 false ---')
for (const c of CASES) {
  const badSig = tamperPayloadChar(c.body)
  const ok = verifySignature(data, badSig, PK, { sig: c.sig, wire: c.wire })
  check(`篡改 sig ${c.name} → false`, ok, false)
}

// ---------- 4. 自定义 userId：错误 userId 验签 → false ----------
console.log("--- 自定义 userId：错误 userId '0000000000000000' 验签 → false ---")
{
  const ok = verifySignature(data, SIGS['der-hex'], PK, {
    sig: 'DER',
    wire: 'HEX',
    userId: '0000000000000000',
  })
  check("错误 userId '0000000000000000' → false", ok, false)
}

// ---------- 5. legacy format 抛 Error ----------
console.log('--- legacy format 抛 Error ---')
{
  let threw = false
  let thrownIsError = false
  try {
    verifySignature(data, SIGS['der-hex'], PK, { format: 'der-hex' })
  } catch (e) {
    threw = true
    thrownIsError = e instanceof Error
  }
  check('legacy format 抛 Error', threw && thrownIsError, true)
}

// ---------- 6. sig×wire 矩阵 ----------
console.log('--- sig×wire 矩阵 ---')
{
  const ok = verifySignature(data, SIGS['der-hex'], PK, { sig: 'DER', wire: 'HEX' })
  check('sig=DER wire=HEX → true', ok, true)
  const ok2 = verifySignature(data, SIGS['raw-base64'], PK, { sig: 'RAW', wire: 'BASE64' })
  check('sig=RAW wire=BASE64 → true', ok2, true)
}

// ---------- 7. LowS rejects high-s (matches PHP default) ----------
// Historical high-s DER vector (still verifies under PERMISSIVE with sm-crypto).
// Note: RAW (r, n-s) malleants are NOT accepted by sm-crypto's SM2 verify.
console.log('--- LowS rejects high-s malleant ---')
{
  const { signatureIsHighS } = require('../src/verify')
  const highDer =
    '3046022100af7db4ae0e2d28e4166907b86a4f0d1a4cb0f390b0325012be8ad965f2b02ae9022100f24f1936a6850c940340daed1a7a9d5b198f36c11e56e0896e4d4e09fd37861f'
  check('fixture high-s der', signatureIsHighS(highDer, true), true)
  const okLow = verifySignature(data, highDer, PK, { sig: 'DER', wire: 'HEX', policy: 'LOW_S' })
  check('HIGH_S under LOW_S → false', okLow, false)
  const okPerm = verifySignature(data, highDer, PK, {
    sig: 'DER',
    wire: 'HEX',
    policy: 'PERMISSIVE',
  })
  check('HIGH_S under PERMISSIVE → true', okPerm, true)
  const okDefault = verifySignature(data, SIGS['raw-hex'], PK, { sig: 'RAW', wire: 'HEX' })
  check('normal low-s default → true', okDefault, true)
  const okHyphen = verifySignature(data, highDer, PK, {
    sig: 'DER',
    wire: 'HEX',
    policy: 'LOW-S',
  })
  check('HIGH_S under LOW-S alias → false', okHyphen, false)
  let unknownThrew = false
  try {
    verifySignature(data, SIGS['der-hex'], PK, { sig: 'DER', wire: 'HEX', policy: 'FOO' })
  } catch (_) {
    unknownThrew = true
  }
  check('unknown policy throws', unknownThrew, true)
}

// ---------- 8. default options = DER×HEX; Uint8Array msg; BASE64URL/BINARY ----------
console.log('--- defaults / TypedArray msg / BASE64URL+BINARY ---')
{
  const okDef = verifySignature(data, SIGS['der-hex'], PK)
  check('omitted options → DER×HEX → true', okDef, true)

  const msgBytes = Uint8Array.from(Buffer.from(data, 'utf8'))
  const okUa = verifySignature(msgBytes, SIGS['der-hex'], PK, { sig: 'DER', wire: 'HEX' })
  check('Uint8Array msg → true', okUa, true)

  const { hexToBase64, base64UrlToHex } = require('../web.js')
  // Derive BASE64URL from der-hex via standard base64 then URL-safe.
  const derB64 = hexToBase64(SIGS['der-hex'])
  const derB64Url = derB64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  const okUrl = verifySignature(data, derB64Url, PK, { sig: 'DER', wire: 'BASE64URL' })
  check('BASE64URL wire → true', okUrl, true)
  // Round-trip sanity for exported helper
  check('base64UrlToHex roundtrip', base64UrlToHex(derB64Url), SIGS['der-hex'])

  const derBin = Buffer.from(SIGS['der-hex'], 'hex')
  const okBin = verifySignature(data, derBin, PK, { sig: 'DER', wire: 'BINARY' })
  check('BINARY wire → true', okBin, true)

  let legacyThrew = false
  try {
    verifySignature(data, SIGS['der-hex'], PK, { format: 'der-hex', wire: 'HEX' })
  } catch (_) {
    legacyThrew = true
  }
  check('legacy format throws', legacyThrew, true)

  let emptyUidThrew = false
  try {
    verifySignature(data, SIGS['der-hex'], PK, { sig: 'DER', wire: 'HEX', userId: '' })
  } catch (_) {
    emptyUidThrew = true
  }
  check('empty userId throws', emptyUidThrew, true)

  // Bad wire shape → false (parity with PHP; no Decode oracle)
  const b64urlBinOk = verifySignature(data, derBin, PK, { sig: 'DER', wire: 'BASE64URL' })
  check('BASE64URL non-string → false', b64urlBinOk, false)
}

// ---------- 9. DER trailing garbage rejected under LowS ----------
console.log('--- DER trailing garbage → LowS parse fail → false ---')
{
  const trailing = SIGS['der-hex'] + '00'
  const ok = verifySignature(data, trailing, PK, { sig: 'DER', wire: 'HEX', policy: 'LOW_S' })
  check('DER+trailing under LOW_S → false', ok, false)
}

// ---------- 10. one-signature Sig×Wire matrix + verifyMany ----------
console.log('--- wire matrix (one signature) + verifyMany ---')
{
  const { verifyMany } = require('../web.js')
  const matrix = require('../../../tests/vectors/sm2_sig_wire_matrix.json')
  const mPk = matrix.public_key
  const mData = matrix.data
  const cases = [
    ['DER', 'HEX', matrix.der_hex],
    ['DER', 'BASE64', matrix.der_base64],
    ['DER', 'BASE64URL', matrix.der_base64url],
    ['RAW', 'HEX', matrix.raw_hex],
    ['RAW', 'BASE64', matrix.raw_base64],
    ['RAW', 'BASE64URL', matrix.raw_base64url],
  ]
  for (const [sig, wire, payload] of cases) {
    const ok = verifySignature(mData, payload, mPk, { sig, wire })
    check(`matrix ${sig}×${wire} → true`, ok, true)
  }
  const derBin = Buffer.from(matrix.der_hex, 'hex')
  const rawBin = Buffer.from(matrix.raw_hex, 'hex')
  check(
    'matrix DER×BINARY → true',
    verifySignature(mData, derBin, mPk, { sig: 'DER', wire: 'BINARY' }),
    true
  )
  check(
    'matrix RAW×BINARY → true',
    verifySignature(mData, rawBin, mPk, { sig: 'RAW', wire: 'BINARY' }),
    true
  )

  const batch = verifyMany(
    [
      { msg: mData, sig: matrix.der_hex },
      { msg: mData + 'x', sig: matrix.der_hex },
      { msg: mData, sig: matrix.raw_hex },
    ],
    mPk,
    { sig: 'DER', wire: 'HEX' }
  )
  // third item is RAW hex under DER options → false
  check('verifyMany [true,false,false]', JSON.stringify(batch), JSON.stringify([true, false, false]))
  const batchRaw = verifyMany([{ msg: mData, sig: matrix.raw_hex }], mPk, {
    sig: 'RAW',
    wire: 'HEX',
  })
  check('verifyMany RAW → [true]', JSON.stringify(batchRaw), JSON.stringify([true]))
  let batchThrew = false
  try {
    verifyMany(new Array(10001).fill({ msg: mData, sig: matrix.der_hex }), mPk, {
      sig: 'DER',
      wire: 'HEX',
    })
  } catch (e) {
    batchThrew = /MAX_BATCH/.test(String(e && e.message))
  }
  check('verifyMany > MAX_BATCH throws', batchThrew, true)
  let bytesThrew = false
  try {
    const chunk = 'x'.repeat(8 * 1024 * 1024 + 1)
    verifyMany(
      [
        { msg: chunk, sig: matrix.der_hex },
        { msg: chunk, sig: matrix.der_hex },
      ],
      mPk,
      { sig: 'DER', wire: 'HEX' }
    )
  } catch (e) {
    bytesThrew = /MAX_BATCH_BYTES/.test(String(e && e.message))
  }
  check('verifyMany > MAX_BATCH_BYTES throws', bytesThrew, true)
}

// ---------- 总结 ----------
const total = pass + fail
console.log('-----')
console.log(`verify.test: ${pass}/${total} passed`)
if (fail > 0) {
  console.log(`FAILED cases: ${failures.join(', ')}`)
  process.exit(1)
}
process.exit(0)
