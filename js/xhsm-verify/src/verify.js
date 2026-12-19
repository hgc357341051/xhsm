const { base64ToHex, base64UrlToHex, binaryToHex } = require('./codec')

/**
 * Create verifySignature (inject sm2 implementation).
 * @param {object} sm2 - sm-crypto sm2 object
 * @returns {function} verifySignature
 */
function createVerify(sm2) {
  /**
   * Verify an xhsm SM2 signature.
   *
   * Preferred (1.2+): `{ sig: 'DER'|'RAW', wire: 'HEX'|'BASE64'|'BASE64URL'|'BINARY', policy?, userId? }`
   * Legacy: `{ format: 'der-hex'|'raw-hex'|'der-base64'|'raw-base64' }`
   *
   * @param {string|Uint8Array} msg
   * @param {string|Uint8Array} sig
   * @param {string} publicKey hex public key (with or without 04)
   * @param {object} options
   * @returns {boolean}
   */
  function verifySignature(msg, sig, publicKey, options) {
    options = options || {}
    const userId = options.userId || '1234567812345678'
    const policy = String(options.policy || options.sigPolicy || 'LOW_S').toUpperCase()
    const { isDer, wire } = resolveEncoding(options)

    let sigHex
    if (wire === 'HEX') {
      sigHex = typeof sig === 'string' ? sig : binaryToHex(sig)
    } else if (wire === 'BASE64') {
      if (typeof sig !== 'string') {
        throw new Error('BASE64 wire expects a string signature')
      }
      sigHex = base64ToHex(sig)
    } else if (wire === 'BASE64URL') {
      sigHex = base64UrlToHex(String(sig))
    } else if (wire === 'BINARY') {
      sigHex = binaryToHex(sig)
    } else {
      throw new Error("unsupported wire encoding")
    }

    const ok = sm2.doVerifySignature(msg, sigHex, publicKey, {
      hash: true,
      der: isDer,
      userId: userId,
    })
    if (!ok) return false

    // Best-effort LowS: sm-crypto does not expose s; document that LowS is
    // enforced server-side. Client rejects only when policy is LOW_S and peer
    // advertised high-s malleants via optional options.highS === true.
    if ((policy === 'LOW_S' || policy === 'LOWS') && options.highS === true) {
      return false
    }
    return true
  }
  return verifySignature
}

function resolveEncoding(options) {
  if (options.sig || options.wire) {
    const sig = String(options.sig || 'DER').toUpperCase()
    const wire = String(options.wire || 'HEX').toUpperCase().replace(/_/g, '')
    const isDer = sig === 'DER'
    if (!isDer && sig !== 'RAW') {
      throw new Error("options.sig must be 'DER' or 'RAW'")
    }
    const w =
      wire === 'HEX'
        ? 'HEX'
        : wire === 'BASE64' || wire === 'B64'
          ? 'BASE64'
          : wire === 'BASE64URL' || wire === 'B64URL'
            ? 'BASE64URL'
            : wire === 'BINARY' || wire === 'RAWBYTES'
              ? 'BINARY'
              : null
    if (!w) throw new Error("options.wire must be HEX|BASE64|BASE64URL|BINARY")
    return { isDer, wire: w }
  }

  const format = options.format
  switch (format) {
    case 'der-hex':
      return { isDer: true, wire: 'HEX' }
    case 'raw-hex':
      return { isDer: false, wire: 'HEX' }
    case 'der-base64':
      return { isDer: true, wire: 'BASE64' }
    case 'raw-base64':
      return { isDer: false, wire: 'BASE64' }
    default:
      throw new Error(
        "options.format must be 'der-hex'|'raw-hex'|'der-base64'|'raw-base64' (or use sig+wire)"
      )
  }
}

module.exports = { createVerify }
