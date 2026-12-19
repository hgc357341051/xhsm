'use strict'

const sm2 = require('sm-crypto').sm2
const { createVerify } = require('./verify')
const { base64ToHex, hexToBase64, base64UrlToHex, binaryToHex } = require('./codec')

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
