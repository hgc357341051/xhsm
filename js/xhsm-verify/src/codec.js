/**
 * Strict base64 → hex (pure JS). Illegal characters throw (B-36).
 * @param {string} base64
 * @returns {string} hex
 */
function base64ToHex(base64) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  const lookup = new Int8Array(128)
  for (let i = 0; i < 128; i++) lookup[i] = -1
  for (let i = 0; i < chars.length; i++) lookup[chars.charCodeAt(i)] = i

  base64 = String(base64).replace(/\s+/g, '').replace(/=+$/, '')

  let buffer = 0
  let bits = 0
  const bytes = []

  for (let i = 0; i < base64.length; i++) {
    const code = base64.charCodeAt(i)
    const val = code < 128 ? lookup[code] : -1
    if (val < 0) {
      throw new Error('invalid base64 encoding')
    }
    buffer = (buffer << 6) | val
    bits += 6
    if (bits >= 8) {
      bits -= 8
      bytes.push((buffer >> bits) & 0xff)
      buffer &= (1 << bits) - 1
    }
  }
  // Reject leftover non-zero bits (strict; aligns closer to Rust base64 crate).
  if (bits !== 0 && buffer !== 0) {
    throw new Error('invalid base64 encoding')
  }

  return bytes
    .map(function (b) {
      return (b & 0xff).toString(16).padStart(2, '0')
    })
    .join('')
}

/**
 * Strict hex → base64. Odd-length hex throws.
 * @param {string} hex
 * @returns {string} base64
 */
function hexToBase64(hex) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  hex = String(hex).replace(/\s+/g, '')
  if (hex.length % 2 !== 0) {
    throw new Error('invalid hex encoding')
  }
  if (hex.length > 0 && !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('invalid hex encoding')
  }

  const bytes = []
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.substr(i, 2), 16))
  }

  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] || 0
    const b1 = bytes[i + 1]
    const b2 = bytes[i + 2]

    out += chars[(b0 >> 2) & 0x3f]
    out += chars[((b0 << 4) & 0x30) | (((b1 !== undefined ? b1 : 0) >> 4) & 0x0f)]

    if (b1 === undefined) {
      out += '=='
      break
    }
    out += chars[((b1 << 2) & 0x3c) | (((b2 !== undefined ? b2 : 0) >> 6) & 0x03)]

    if (b2 === undefined) {
      out += '='
      break
    }
    out += chars[b2 & 0x3f]
  }

  return out
}

/**
 * Base64URL (no padding) → hex.
 * @param {string} b64url
 * @returns {string} hex
 */
function base64UrlToHex(b64url) {
  let s = String(b64url).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
  while (s.length % 4) s += '='
  return base64ToHex(s)
}

/**
 * Binary (string, Uint8Array / Buffer, ArrayBuffer, or ArrayLike) → lowercase hex.
 * @param {string|Uint8Array|Buffer|ArrayBuffer|ArrayLike<number>} data
 * @returns {string}
 */
function binaryToHex(data) {
  let bytes
  if (typeof data === 'string') {
    bytes = []
    for (let i = 0; i < data.length; i++) bytes.push(data.charCodeAt(i) & 0xff)
  } else if (typeof ArrayBuffer !== 'undefined' && data instanceof ArrayBuffer) {
    bytes = Array.prototype.slice.call(new Uint8Array(data))
  } else if (
    data &&
    typeof data.byteLength === 'number' &&
    typeof data.byteOffset === 'number' &&
    data.buffer &&
    typeof data.length === 'number'
  ) {
    // TypedArray / Buffer view — use byteOffset/byteLength (not underlying buffer alone).
    bytes = Array.prototype.slice.call(
      new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    )
  } else if (data && typeof data.length === 'number') {
    bytes = Array.prototype.slice.call(data)
  } else {
    throw new Error('invalid binary input')
  }
  return bytes
    .map(function (b) {
      return (b & 0xff).toString(16).padStart(2, '0')
    })
    .join('')
}

module.exports = { base64ToHex, hexToBase64, base64UrlToHex, binaryToHex }
