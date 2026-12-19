const sm2 = require('miniprogram-sm-crypto').sm2
const { createVerify } = require('./src/verify')
const { base64ToHex, hexToBase64, base64UrlToHex, binaryToHex } = require('./src/codec')
const verifySignature = createVerify(sm2)
const verifyMany = verifySignature.verifyMany
module.exports = {
  verifySignature,
  verifyMany,
  base64ToHex,
  hexToBase64,
  base64UrlToHex,
  binaryToHex,
}
