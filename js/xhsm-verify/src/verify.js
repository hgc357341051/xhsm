const { base64ToHex, base64UrlToHex, binaryToHex } = require('./codec')

// SM2 curve order n (GB/T 32918.1). Low-s means s <= n/2.
const SM2_N = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6E21C6052B53BBF40939D54123')
const SM2_HALF_N = SM2_N >> 1n

/**
 * Create verifySignature (inject sm2 implementation).
 * @param {object} sm2 - sm-crypto sm2 object
 * @returns {function} verifySignature
 */
function createVerify(sm2) {
  /**
   * Verify an xhsm SM2 signature.
   *
   * Options: `{ sig: 'DER'|'RAW', wire: 'HEX'|'BASE64'|'BASE64URL'|'BINARY', policy?, userId? }`
   * Legacy welded `format` tokens were removed in 1.6.0 — use sig+wire.
   *
   * Default (empty / omitted options): DER × HEX, policy LOW_S — matches PHP xhsm.
   *
   * @param {string|Uint8Array|ArrayBuffer|ArrayLike<number>} msg
   * @param {string|Uint8Array} sig
   * @param {string} publicKey hex public key (with or without 04)
   * @param {object} [options]
   * @returns {boolean}
   */
  function verifySignature(msg, sig, publicKey, options) {
    options = options || {}
    const userId = resolveUserId(options)
    const policy = parsePolicy(options.policy || options.sigPolicy || 'LOW_S')
    const { isDer, wire } = resolveEncoding(options)

    // Bad wire / shape → false (parity with PHP verify soft-fail; no Decode oracle).
    let sigHex
    try {
      if (wire === 'HEX') {
        sigHex = typeof sig === 'string' ? normalizeHex(sig) : binaryToHex(sig)
      } else if (wire === 'BASE64') {
        if (typeof sig !== 'string') return false
        sigHex = base64ToHex(sig)
      } else if (wire === 'BASE64URL') {
        if (typeof sig !== 'string') return false
        sigHex = base64UrlToHex(sig)
      } else if (wire === 'BINARY') {
        sigHex = binaryToHex(sig)
      } else {
        throw new Error('unsupported wire encoding')
      }
    } catch (e) {
      if (e && e.message === 'unsupported wire encoding') throw e
      return false
    }

    // sm-crypto arrayToHex uses .map(); TypedArray .map clamps to bytes — convert first.
    const msgForPeer = normalizeMsg(msg)

    // Always run peer verify before LowS gate (parity with xhsm-core ≥1.8.0).
    const cryptoOk = !!sm2.doVerifySignature(msgForPeer, sigHex, publicKey, {
      hash: true,
      der: isDer,
      userId: userId,
    })
    if (policy === 'LOW_S') {
      let highS = false
      try {
        highS = signatureIsHighS(sigHex, isDer)
      } catch (_) {
        return false
      }
      return cryptoOk && !highS
    }
    return cryptoOk
  }

  /** Soft caps matching xhsm-core `MAX_BATCH` / `MAX_BATCH_BYTES` (DoS hygiene). */
  const MAX_BATCH = 10000
  const MAX_BATCH_BYTES = 16 * 1024 * 1024

  function messageByteLength(msg) {
    if (msg == null) return 0
    if (typeof msg === 'string') {
      if (typeof Buffer !== 'undefined' && typeof Buffer.byteLength === 'function') {
        return Buffer.byteLength(msg)
      }
      if (typeof TextEncoder !== 'undefined') {
        return new TextEncoder().encode(msg).byteLength
      }
      return msg.length
    }
    if (typeof ArrayBuffer !== 'undefined' && msg instanceof ArrayBuffer) return msg.byteLength
    if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView && ArrayBuffer.isView(msg)) {
      return msg.byteLength
    }
    if (Array.isArray(msg) || (msg && typeof msg.length === 'number')) return msg.length
    return 0
  }

  /**
   * Batch verify: same public key / options for every item.
   * @param {Array<{msg: *, sig: *}>} items
   * @param {string} publicKey
   * @param {object} [options]
   * @returns {boolean[]}
   */
  function verifyMany(items, publicKey, options) {
    if (!Array.isArray(items)) {
      throw new Error('verifyMany expects an array of {msg, sig}')
    }
    if (items.length > MAX_BATCH) {
      throw new Error('verifyMany exceeds MAX_BATCH (10000 items)')
    }
    let total = 0
    for (const it of items) {
      if (!it || typeof it !== 'object') {
        throw new Error('verifyMany item must be {msg, sig}')
      }
      total += messageByteLength(it.msg)
      if (total > MAX_BATCH_BYTES) {
        throw new Error('verifyMany exceeds MAX_BATCH_BYTES (16 MiB total)')
      }
    }
    return items.map((it) => verifySignature(it.msg, it.sig, publicKey, options))
  }

  return Object.assign(verifySignature, { verifyMany })
}

/** Empty userId must throw (PHP InvalidParam); omitted → default ZA id. */
function resolveUserId(options) {
  const raw =
    options.userId !== undefined
      ? options.userId
      : options.user_id !== undefined
        ? options.user_id
        : undefined
  if (raw === undefined || raw === null) {
    return '1234567812345678'
  }
  if (typeof raw !== 'string') {
    throw new Error('options.userId must be a string')
  }
  if (raw === '') {
    throw new Error('options.userId must be non-empty')
  }
  return raw
}

/** Normalize policy aliases to LOW_S | PERMISSIVE; unknown → throw (PHP parity). */
function parsePolicy(raw) {
  const p = String(raw)
    .toUpperCase()
    .replace(/-/g, '_')
  if (p === 'LOW_S' || p === 'LOWS') return 'LOW_S'
  if (p === 'PERMISSIVE' || p === 'LEGACY') return 'PERMISSIVE'
  throw new Error("options.policy must be 'LOW_S' or 'PERMISSIVE'")
}

function normalizeMsg(msg) {
  if (typeof msg === 'string') return msg
  if (msg instanceof ArrayBuffer) {
    return Array.from(new Uint8Array(msg))
  }
  if (msg && typeof msg.length === 'number') {
    return Array.from(msg)
  }
  throw new Error('msg must be string, Uint8Array, Buffer, or ArrayBuffer')
}

function resolveEncoding(options) {
  if (options.format != null && options.format !== '') {
    throw new Error('legacy options.format removed; use sig+wire')
  }

  if (options.sig == null && options.wire == null) {
    // Match PHP defaults: DER × HEX.
    return { isDer: true, wire: 'HEX' }
  }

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
  if (!w) throw new Error('options.wire must be HEX|BASE64|BASE64URL|BINARY')
  return { isDer, wire: w }
}

function normalizeHex(hex) {
  const s = String(hex).replace(/\s+/g, '')
  if (s.length % 2 !== 0 || (s.length > 0 && !/^[0-9a-fA-F]+$/.test(s))) {
    throw new Error('invalid hex encoding')
  }
  return s.toLowerCase()
}

function hexToBytes(hex) {
  const s = normalizeHex(hex)
  const out = new Uint8Array(s.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.substr(i * 2, 2), 16)
  }
  return out
}

function bytesToHex(bytes) {
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] & 0xff).toString(16).padStart(2, '0')
  }
  return out
}

/**
 * Extract 32-byte big-endian s from RAW (64B) or DER SEQUENCE{r,s}.
 * Strict: reject trailing garbage and non-shortest INTEGER (align with xhsm-core asn1.rs).
 */
function extractS(sigHex, isDer) {
  const bytes = hexToBytes(sigHex)
  if (!isDer) {
    if (bytes.length !== 64) throw new Error('RAW signature must be 64 bytes')
    return BigInt('0x' + bytesToHex(bytes.subarray(32, 64)))
  }
  let i = 0
  if (bytes[i++] !== 0x30) throw new Error('invalid DER signature')
  const seqLen = readLen(bytes, i)
  i = seqLen.next
  if (i + seqLen.len !== bytes.length) {
    throw new Error('DER SEQUENCE length mismatch')
  }
  // r
  if (bytes[i++] !== 0x02) throw new Error('invalid DER signature')
  const rLen = readLen(bytes, i)
  i = rLen.next
  const rBytes = bytes.subarray(i, i + rLen.len)
  checkShortestInteger(rBytes)
  i += rLen.len
  // s
  if (bytes[i++] !== 0x02) throw new Error('invalid DER signature')
  const sLen = readLen(bytes, i)
  i = sLen.next
  if (sLen.len < 1 || i + sLen.len > bytes.length) throw new Error('invalid DER signature')
  const sBytesRaw = bytes.subarray(i, i + sLen.len)
  checkShortestInteger(sBytesRaw)
  i += sLen.len
  if (i !== bytes.length) throw new Error('DER trailing data')

  let sBytes = sBytesRaw
  while (sBytes.length > 1 && sBytes[0] === 0x00) {
    sBytes = sBytes.subarray(1)
  }
  if (sBytes.length === 0 || sBytes.length > 32) throw new Error('invalid DER s')
  return BigInt('0x' + bytesToHex(sBytes))
}

function checkShortestInteger(bytes) {
  if (bytes.length === 0) throw new Error('empty DER INTEGER')
  if (bytes.length > 1 && bytes[0] === 0x00 && (bytes[1] & 0x80) === 0) {
    throw new Error('non-shortest DER INTEGER encoding')
  }
}

function readLen(bytes, i) {
  if (i >= bytes.length) throw new Error('invalid DER length')
  const first = bytes[i++]
  if (first < 0x80) return { len: first, next: i }
  const n = first & 0x7f
  if (n === 0 || n > 2 || i + n > bytes.length) throw new Error('invalid DER length')
  let len = 0
  for (let k = 0; k < n; k++) len = (len << 8) | bytes[i++]
  return { len, next: i }
}

function signatureIsHighS(sigHex, isDer) {
  const s = extractS(sigHex, isDer)
  return s > SM2_HALF_N
}

/** Build RAW hex with s' = n - s (for tests / malleability demos). */
function negateSRawHex(rawHex) {
  const bytes = hexToBytes(rawHex)
  if (bytes.length !== 64) throw new Error('RAW signature must be 64 bytes')
  const s = BigInt('0x' + bytesToHex(bytes.subarray(32, 64)))
  const sNeg = SM2_N - s
  let hex = sNeg.toString(16)
  if (hex.length > 64) throw new Error('s out of range')
  hex = hex.padStart(64, '0')
  return bytesToHex(bytes.subarray(0, 32)) + hex
}

module.exports = { createVerify, signatureIsHighS, negateSRawHex, SM2_N, SM2_HALF_N, parsePolicy }
