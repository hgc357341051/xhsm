'use strict'

const sm2 = require('sm-crypto').sm2
const { createVerify } = require('./verify')
const { base64ToHex, hexToBase64, base64UrlToHex, binaryToHex } = require('./codec')

const verifySignature = createVerify(sm2)

module.exports = {
  verifySignature,
  base64ToHex,
  hexToBase64,
  base64UrlToHex,
  binaryToHex,
}
