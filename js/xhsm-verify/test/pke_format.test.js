// Live SM2-PKE layout check vs xhsm (no private keys committed).
// Asserts sm-crypto ≥ 0.5 ciphertext is C1(64)||C3(32)||C2(n) without 04 prefix.

const sm2 = require('sm-crypto').sm2
const fs = require('fs')
const path = require('path')

const format = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../tests/vectors/sm2_pke_format.json'), 'utf8')
)

let pass = 0
let fail = 0

function check(name, ok) {
  if (ok) {
    pass++
    console.log(`  [PASS] ${name}`)
  } else {
    fail++
    console.log(`  [FAIL] ${name}`)
  }
}

console.log('===== pke_format.test =====')

const kp = sm2.generateKeyPairHex()
const plain = 'xhsm-pke-layout'
const ctHex = sm2.doEncrypt(plain, kp.publicKey)
const n = Buffer.byteLength(plain, 'utf8')
const expectHexLen = 2 * (64 + 32 + n)

check('ct hex length = 2*(64+32+n)', ctHex.length === expectHexLen)
check('ct does not start with 04', !ctHex.toLowerCase().startsWith('04'))
check('format doc c1_bytes=64', format.xhsm.c1_bytes === 64)
check('format doc sm-crypto peer c1=64', format.peers['sm-crypto_ge_0.5'].c1_bytes === 64)

// Roundtrip inside sm-crypto (sanity; not xhsm decrypt — that needs PHP/Rust in CI).
const pt = sm2.doDecrypt(ctHex, kp.privateKey)
check('sm-crypto self roundtrip', pt === plain)

console.log('-----')
console.log(`pke_format.test: ${pass}/${pass + fail} passed`)
process.exit(fail > 0 ? 1 : 0)
