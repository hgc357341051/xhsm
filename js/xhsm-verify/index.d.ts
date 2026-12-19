export type SignatureFormat = 'der-hex' | 'raw-hex' | 'der-base64' | 'raw-base64'
export type SigEncoding = 'DER' | 'RAW'
export type WireEncoding = 'HEX' | 'BASE64' | 'BASE64URL' | 'BINARY'
export type SigPolicy = 'LOW_S' | 'LOWS' | 'LOW-S' | 'PERMISSIVE' | 'LEGACY'

export interface VerifyOptions {
  /** Preferred (1.2+): orthogonal to `wire`. */
  sig?: SigEncoding
  /** Preferred (1.2+): orthogonal to `sig`. */
  wire?: WireEncoding
  /** Legacy combined format (still accepted when sig/wire omitted). */
  format?: SignatureFormat
  /** Default LOW_S — rejects high-s malleants (matches PHP xhsm). */
  policy?: SigPolicy | string
  sigPolicy?: SigPolicy | string
  userId?: string
  user_id?: string
}

export declare function verifySignature(
  msg: string | Uint8Array | ArrayBuffer | ArrayLike<number>,
  sig: string | Uint8Array | ArrayBuffer | ArrayLike<number>,
  publicKey: string,
  options?: VerifyOptions
): boolean

/** Batch verify with one public key / options; returns parallel booleans. */
export declare function verifyMany(
  items: Array<{
    msg: string | Uint8Array | ArrayBuffer | ArrayLike<number>
    sig: string | Uint8Array | ArrayBuffer | ArrayLike<number>
  }>,
  publicKey: string,
  options?: VerifyOptions
): boolean[]

export declare function base64ToHex(base64: string): string
export declare function hexToBase64(hex: string): string
export declare function base64UrlToHex(b64url: string): string
export declare function binaryToHex(
  data: string | Uint8Array | ArrayBuffer | ArrayLike<number>
): string
