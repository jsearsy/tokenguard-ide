/**
 * Hypnotic Assembly LLC — Shared Offline Ed25519 License Engine
 *
 * Canonical token format:
 *   HA1.<base64url(payloadJson)>.<base64url(ed25519Sig)>
 *
 * Signing input:
 *   UTF-8 bytes of `HA1.<base64url(payloadJson)>`
 *
 * Runtime support:
 *   - Universal ESM (Node 22+, Chrome 137+, Firefox 129+, Safari 17+, Cloudflare Workers)
 *   - Zero npm dependencies, zero network calls (compatible with `connect-src 'none'`)
 *   - Built-in pure-JS BigInt RFC 8032 Ed25519 + FIPS 180-4 SHA-512 fallback for
 *     air-gapped `file://` non-secure contexts where `crypto.subtle` is undefined.
 */

export const TOKEN_VERSION = 'HA1';
export const CANONICAL_ISSUER = 'hypnotic-assembly';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: true });

// RFC 8410 ASN.1 DER prefixes for Ed25519 keys
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

// ============================================================================
// Pure Uint8Array Base64 / Base64URL (works in Node, Workers, Browser & file://)
// ============================================================================

const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function encodeBase64Alphabet(bytes, alphabet, pad) {
  let out = '';
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < len ? bytes[i + 1] : 0;
    const b2 = i + 2 < len ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += alphabet[(n >>> 18) & 63];
    out += alphabet[(n >>> 12) & 63];
    out += i + 1 < len ? alphabet[(n >>> 6) & 63] : pad ? '=' : '';
    out += i + 2 < len ? alphabet[n & 63] : pad ? '=' : '';
  }
  return out;
}

export function bytesToBase64(bytes) {
  return encodeBase64Alphabet(bytes, B64_STD, true);
}

export function bytesToBase64Url(bytes) {
  return encodeBase64Alphabet(bytes, B64_URL, false);
}

function decodeBase64Core(input, { urlOnly = false } = {}) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Base64 input must be a non-empty string');
  }
  const clean = urlOnly ? input : input.replace(/\s+/g, '');
  if (urlOnly && !/^[A-Za-z0-9_-]+$/.test(clean)) {
    throw new Error('Invalid base64url characters');
  }
  if (!urlOnly && !/^[A-Za-z0-9+/_-]+=*$/.test(clean)) {
    throw new Error('Invalid base64 characters');
  }
  const normalized = clean.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  const rem = normalized.length % 4;
  if (rem === 1) {
    throw new Error('Invalid base64 length');
  }
  const outLen = Math.floor((normalized.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let oi = 0;

  for (let i = 0; i < normalized.length; i += 4) {
    const c0 = B64_STD.indexOf(normalized[i]);
    const c1 = B64_STD.indexOf(normalized[i + 1]);
    const c2 = i + 2 < normalized.length ? B64_STD.indexOf(normalized[i + 2]) : 0;
    const c3 = i + 3 < normalized.length ? B64_STD.indexOf(normalized[i + 3]) : 0;
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      throw new Error('Invalid base64 character');
    }
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[oi++] = (n >>> 16) & 0xff;
    if (i + 2 < normalized.length) out[oi++] = (n >>> 8) & 0xff;
    if (i + 3 < normalized.length) out[oi++] = n & 0xff;
  }
  return out;
}

export function base64UrlToBytes(str) {
  return decodeBase64Core(str, { urlOnly: true });
}

export function base64ToBytes(str) {
  return decodeBase64Core(str, { urlOnly: false });
}

function derToPem(derBytes, label) {
  const b64 = bytesToBase64(derBytes);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function pemToDer(pem, expectedLabel) {
  const regex = new RegExp(
    `-----BEGIN ${expectedLabel}-----([\\s\\S]+?)-----END ${expectedLabel}-----`,
  );
  const match = regex.exec(pem);
  if (!match) {
    throw new Error(`Invalid PEM block for ${expectedLabel}`);
  }
  return base64ToBytes(match[1]);
}

function prefixEquals(bytes, prefix) {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

// ============================================================================
// Pure-JS FIPS 180-4 SHA-512 (zero dependencies, works under file://)
// ============================================================================

const MASK64 = 0xffffffffffffffffn;

const SHA512_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function rotr64(x, n) {
  const bn = BigInt(n);
  return ((x >> bn) | (x << (64n - bn))) & MASK64;
}

export function sha512PureJS(data) {
  const msg = data instanceof Uint8Array ? data : new Uint8Array(data);
  const bitLen = BigInt(msg.length) * 8n;
  const paddedLen = Math.ceil((msg.length + 17) / 128) * 128;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;

  // Write 128-bit big-endian bit length into final 16 bytes
  let lenVal = bitLen;
  for (let i = paddedLen - 1; i >= paddedLen - 16 && lenVal > 0n; i--) {
    padded[i] = Number(lenVal & 0xffn);
    lenVal >>= 8n;
  }

  let [h0, h1, h2, h3, h4, h5, h6, h7] = SHA512_IV;
  const w = new Array(80);

  for (let offset = 0; offset < paddedLen; offset += 128) {
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 8;
      w[i] =
        (BigInt(padded[p]) << 56n) |
        (BigInt(padded[p + 1]) << 48n) |
        (BigInt(padded[p + 2]) << 40n) |
        (BigInt(padded[p + 3]) << 32n) |
        (BigInt(padded[p + 4]) << 24n) |
        (BigInt(padded[p + 5]) << 16n) |
        (BigInt(padded[p + 6]) << 8n) |
        BigInt(padded[p + 7]);
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }

    h0 = (h0 + a) & MASK64;
    h1 = (h1 + b) & MASK64;
    h2 = (h2 + c) & MASK64;
    h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64;
    h5 = (h5 + f) & MASK64;
    h6 = (h6 + g) & MASK64;
    h7 = (h7 + h) & MASK64;
  }

  const out = new Uint8Array(64);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    let v = hs[i];
    for (let b = 7; b >= 0; b--) {
      out[i * 8 + b] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  return out;
}

// ============================================================================
// Pure-JS BigInt RFC 8032 Ed25519 Verifier (air-gapped `file://` compatible)
// ============================================================================

const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;

function mod(a, m = ED_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m = ED_P) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

const ED_INV = (a) => modPow(a, ED_P - 2n, ED_P);
const ED_D = mod(-121665n * ED_INV(121666n));
const ED_D2 = mod(2n * ED_D);
const ED_SQRT_M1 = modPow(2n, (ED_P - 1n) >> 2n, ED_P);
const ED_EXP_P5_8 = (ED_P - 5n) >> 3n;

const ED_BY = mod(4n * ED_INV(5n));
const ED_BX = (() => {
  const u = mod(ED_BY * ED_BY - 1n);
  const v = mod(ED_D * ED_BY * ED_BY + 1n);
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  let x = mod(u * v3 * modPow(u * v7, ED_EXP_P5_8));
  if (mod(v * x * x) !== u) x = mod(x * ED_SQRT_M1);
  if ((x & 1n) === 1n) x = ED_P - x;
  return x;
})();

const ED_IDENTITY = [0n, 1n, 1n, 0n];
const ED_BASE = [ED_BX, ED_BY, 1n, mod(ED_BX * ED_BY)];

function bytesToBigIntLE(bytes) {
  let acc = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

// Complete unified extended twisted Edwards addition (RFC 8032 §5.1.4, a = -1)
function pointAdd(p1, p2) {
  const [x1, y1, z1, t1] = p1;
  const [x2, y2, z2, t2] = p2;
  const A = mod((y1 - x1) * (y2 - x2));
  const B = mod((y1 + x1) * (y2 + x2));
  const C = mod(t1 * ED_D2 * t2);
  const D = mod(z1 * 2n * z2);
  const E = mod(B - A);
  const F = mod(D - C);
  const G = mod(D + C);
  const H = mod(B + A);
  return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
}

function pointMul(point, scalar) {
  let res = ED_IDENTITY;
  let addend = point;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) res = pointAdd(res, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return res;
}

function pointEqual(p1, p2) {
  const [x1, y1, z1] = p1;
  const [x2, y2, z2] = p2;
  return mod(x1 * z2 - x2 * z1) === 0n && mod(y1 * z2 - y2 * z1) === 0n;
}

function decodePoint(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return null;
  const xSign = (bytes[31] >> 7) & 1;
  const yBytes = new Uint8Array(bytes);
  yBytes[31] &= 0x7f;
  const y = bytesToBigIntLE(yBytes);
  if (y >= ED_P) return null;

  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(ED_D * y2 + 1n);
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  let x = mod(u * v3 * modPow(u * v7, ED_EXP_P5_8));

  const vx2 = mod(v * x * x);
  if (vx2 !== u) {
    if (vx2 !== mod(-u)) return null;
    x = mod(x * ED_SQRT_M1);
  }
  if (x === 0n && xSign === 1) return null;
  if (Number(x & 1n) !== xSign) x = ED_P - x;
  return [x, y, 1n, mod(x * y)];
}

/**
 * Pure-JS RFC 8032 Ed25519 signature verifier (synchronous, zero WebCrypto dependency).
 */
export function ed25519VerifyPureJS(signatureBytes, messageBytes, publicKeyBytes) {
  if (
    !(signatureBytes instanceof Uint8Array) ||
    signatureBytes.length !== 64 ||
    !(publicKeyBytes instanceof Uint8Array) ||
    publicKeyBytes.length !== 32 ||
    !(messageBytes instanceof Uint8Array)
  ) {
    return false;
  }

  const rBytes = signatureBytes.subarray(0, 32);
  const sBytes = signatureBytes.subarray(32, 64);
  const S = bytesToBigIntLE(sBytes);
  if (S >= ED_L) return false;

  const A = decodePoint(publicKeyBytes);
  if (!A) return false;
  const R = decodePoint(rBytes);
  if (!R) return false;

  const hashInput = new Uint8Array(64 + messageBytes.length);
  hashInput.set(rBytes, 0);
  hashInput.set(publicKeyBytes, 32);
  hashInput.set(messageBytes, 64);

  const k = bytesToBigIntLE(sha512PureJS(hashInput)) % ED_L;
  const lhs = pointMul(ED_BASE, S);
  const rhs = pointAdd(R, pointMul(A, k));
  return pointEqual(lhs, rhs);
}

// ============================================================================
// Key Parsing & Generation
// ============================================================================

export function parsePublicKeyToRaw(publicKeyInput) {
  if (publicKeyInput instanceof Uint8Array) {
    if (publicKeyInput.length === 32) return new Uint8Array(publicKeyInput);
    if (publicKeyInput.length === 44 && prefixEquals(publicKeyInput, ED25519_SPKI_PREFIX)) {
      return publicKeyInput.slice(12);
    }
    throw new Error('Ed25519 public key bytes must be 32-byte raw or 44-byte SPKI DER');
  }

  if (typeof publicKeyInput === 'string') {
    const trimmed = publicKeyInput.trim();
    if (trimmed.includes('-----BEGIN PUBLIC KEY-----')) {
      return parsePublicKeyToRaw(pemToDer(trimmed, 'PUBLIC KEY'));
    }
    return parsePublicKeyToRaw(base64ToBytes(trimmed));
  }

  if (publicKeyInput && typeof publicKeyInput === 'object' && publicKeyInput.kty === 'OKP') {
    if (publicKeyInput.crv !== 'Ed25519' || typeof publicKeyInput.x !== 'string') {
      throw new Error('Invalid Ed25519 JWK public key');
    }
    return parsePublicKeyToRaw(base64UrlToBytes(publicKeyInput.x));
  }

  throw new Error('Unsupported Ed25519 public key format');
}

async function importPrivateKey(privateKeyInput) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto subtle is required for Ed25519 signing');
  }

  if (privateKeyInput && typeof privateKeyInput === 'object' && privateKeyInput.type === 'private') {
    return privateKeyInput;
  }

  if (privateKeyInput && typeof privateKeyInput === 'object' && privateKeyInput.kty === 'OKP') {
    return subtle.importKey('jwk', privateKeyInput, { name: 'Ed25519' }, false, ['sign']);
  }

  let bytes;
  if (privateKeyInput instanceof Uint8Array) {
    bytes = privateKeyInput;
  } else if (typeof privateKeyInput === 'string') {
    const trimmed = privateKeyInput.trim();
    if (trimmed.includes('-----BEGIN PRIVATE KEY-----')) {
      bytes = pemToDer(trimmed, 'PRIVATE KEY');
    } else {
      bytes = base64ToBytes(trimmed);
    }
  } else {
    throw new Error('Unsupported Ed25519 private key format');
  }

  let pkcs8Bytes;
  if (bytes.length === 32) {
    pkcs8Bytes = new Uint8Array(48);
    pkcs8Bytes.set(ED25519_PKCS8_PREFIX, 0);
    pkcs8Bytes.set(bytes, 16);
  } else if (bytes.length === 48 && prefixEquals(bytes, ED25519_PKCS8_PREFIX)) {
    pkcs8Bytes = bytes;
  } else {
    throw new Error('Ed25519 private key must be 32-byte raw seed or 48-byte PKCS#8 DER');
  }

  return subtle.importKey('pkcs8', pkcs8Bytes, { name: 'Ed25519' }, false, ['sign']);
}

/**
 * Generates an ephemeral Ed25519 keypair via WebCrypto (for CLI/dev/tests only).
 * Never commit production private keys to git.
 */
export async function generateKeypair() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto subtle is required to generate Ed25519 keypairs');
  }

  const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const publicKeyRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  const publicKeySpki = new Uint8Array(await subtle.exportKey('spki', pair.publicKey));
  const privateKeyPkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
  const publicKeyJwk = await subtle.exportKey('jwk', pair.publicKey);
  const privateKeyJwk = await subtle.exportKey('jwk', pair.privateKey);
  const privateKeySeed = privateKeyPkcs8.slice(16);

  return {
    publicKeyRaw,
    publicKeyBase64Url: bytesToBase64Url(publicKeyRaw),
    publicKeySpkiPem: derToPem(publicKeySpki, 'PUBLIC KEY'),
    publicKeyJwk,
    privateKeyPkcs8,
    privateKeyPkcs8Base64: bytesToBase64(privateKeyPkcs8),
    privateKeyPkcs8Base64Url: bytesToBase64Url(privateKeyPkcs8),
    privateKeyPkcs8Pem: derToPem(privateKeyPkcs8, 'PRIVATE KEY'),
    privateKeySeedBase64Url: bytesToBase64Url(privateKeySeed),
    privateKeyJwk,
  };
}

// ============================================================================
// Payload Normalization, Signing & Verification
// ============================================================================

function normalizeAndValidatePayload(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('License payload must be a plain object');
  }

  const iss = input.iss ?? CANONICAL_ISSUER;
  if (iss !== CANONICAL_ISSUER) {
    throw new Error(`Invalid issuer: expected "${CANONICAL_ISSUER}"`);
  }

  const sku = typeof input.sku === 'string' ? input.sku.trim() : '';
  if (!sku) throw new Error('License payload requires a non-empty "sku"');

  const tier = typeof input.tier === 'string' ? input.tier.trim() : '';
  if (!tier) throw new Error('License payload requires a non-empty "tier"');

  const seats = input.seats ?? 1;
  if (!Number.isInteger(seats) || seats < 1) {
    throw new Error('License payload "seats" must be a positive integer');
  }

  const sub = typeof input.sub === 'string' ? input.sub.trim() : '';
  if (!sub) throw new Error('License payload requires a non-empty "sub"');

  const iat = input.iat ?? Math.floor(Date.now() / 1000);
  if (!Number.isInteger(iat) || iat <= 0) {
    throw new Error('License payload "iat" must be a positive Unix timestamp (seconds)');
  }

  const exp = input.exp;
  if (!Number.isInteger(exp) || exp <= iat) {
    throw new Error('License payload "exp" must be an integer Unix timestamp strictly greater than "iat"');
  }

  const features = input.features ?? [];
  if (!Array.isArray(features) || !features.every((f) => typeof f === 'string' && f.length > 0)) {
    throw new Error('License payload "features" must be an array of non-empty strings');
  }

  const canonical = {
    iss,
    sku,
    tier,
    seats,
    sub,
    iat,
    exp,
    features: [...features],
  };

  // Preserve safe optional metadata fields if provided
  for (const extraKey of ['jti', 'orderId', 'customerId', 'org']) {
    if (typeof input[extraKey] === 'string' && input[extraKey].trim().length > 0) {
      canonical[extraKey] = input[extraKey].trim();
    }
  }

  return canonical;
}

/**
 * Signs a canonical Hypnotic Assembly license payload into an `HA1.<payload>.<sig>` token.
 */
export async function signLicense(payload, privateKey) {
  const canonicalPayload = normalizeAndValidatePayload(payload);
  const key = await importPrivateKey(privateKey);
  const payloadB64u = bytesToBase64Url(TEXT_ENCODER.encode(JSON.stringify(canonicalPayload)));
  const signingInput = `${TOKEN_VERSION}.${payloadB64u}`;
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: 'Ed25519' },
    key,
    TEXT_ENCODER.encode(signingInput),
  );
  const sigB64u = bytesToBase64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64u}`;
}

function parseTokenEnvelope(token) {
  if (typeof token !== 'string') {
    return { ok: false, code: 'INVALID_FORMAT', reason: 'Token must be a string' };
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_VERSION || !parts[1] || !parts[2]) {
    return {
      ok: false,
      code: 'INVALID_FORMAT',
      reason: `Token must match ${TOKEN_VERSION}.<payload>.<signature>`,
    };
  }

  let payloadBytes;
  let signatureBytes;
  let payload;
  try {
    payloadBytes = base64UrlToBytes(parts[1]);
    signatureBytes = base64UrlToBytes(parts[2]);
    payload = JSON.parse(TEXT_DECODER.decode(payloadBytes));
  } catch (err) {
    return {
      ok: false,
      code: 'INVALID_ENCODING',
      reason: `Failed to decode license token: ${err.message}`,
    };
  }

  if (signatureBytes.length !== 64) {
    return {
      ok: false,
      code: 'INVALID_SIGNATURE',
      reason: 'Ed25519 signature must be exactly 64 bytes',
    };
  }

  const signingInputBytes = TEXT_ENCODER.encode(`${parts[0]}.${parts[1]}`);
  return { ok: true, payload, signatureBytes, signingInputBytes };
}

function validateClaims(payload, { expectedSku, nowMs, clockSkewSec = 0 } = {}) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, code: 'INVALID_PAYLOAD', reason: 'Payload must be a JSON object' };
  }
  if (payload.iss !== CANONICAL_ISSUER) {
    return {
      ok: false,
      code: 'INVALID_ISSUER',
      reason: `Unexpected issuer "${String(payload.iss ?? '')}"`,
    };
  }

  let normalized;
  try {
    normalized = normalizeAndValidatePayload(payload);
  } catch (err) {
    return { ok: false, code: 'INVALID_PAYLOAD', reason: err.message };
  }

  if (expectedSku && normalized.sku !== expectedSku) {
    return {
      ok: false,
      code: 'SKU_MISMATCH',
      reason: `License SKU "${normalized.sku}" does not match expected "${expectedSku}"`,
    };
  }

  const nowSec = Math.floor((nowMs ?? Date.now()) / 1000);
  if (nowSec >= normalized.exp + clockSkewSec) {
    return {
      ok: false,
      code: 'EXPIRED',
      reason: `License expired at ${new Date(normalized.exp * 1000).toISOString()}`,
    };
  }
  if (normalized.iat > nowSec + clockSkewSec) {
    return {
      ok: false,
      code: 'NOT_YET_VALID',
      reason: `License not valid before ${new Date(normalized.iat * 1000).toISOString()}`,
    };
  }

  return { ok: true, payload: normalized };
}

/**
 * Synchronous pure-JS BigInt Ed25519 license verifier.
 * Designed for air-gapped `file://` HTML bundles where `globalThis.crypto.subtle` is undefined.
 */
export function verifyLicensePureJS(token, publicKeyInput, options = {}) {
  const env = parseTokenEnvelope(token);
  if (!env.ok) return { valid: false, engine: 'pure-js', code: env.code, reason: env.reason };

  let pubKeyBytes;
  try {
    pubKeyBytes = parsePublicKeyToRaw(publicKeyInput);
  } catch (err) {
    return { valid: false, engine: 'pure-js', code: 'INVALID_PUBLIC_KEY', reason: err.message };
  }

  const sigOk = ed25519VerifyPureJS(env.signatureBytes, env.signingInputBytes, pubKeyBytes);
  if (!sigOk) {
    return {
      valid: false,
      engine: 'pure-js',
      code: 'INVALID_SIGNATURE',
      reason: 'Ed25519 signature verification failed',
    };
  }

  const claims = validateClaims(env.payload, options);
  if (!claims.ok) {
    return { valid: false, engine: 'pure-js', code: claims.code, reason: claims.reason };
  }

  return {
    valid: true,
    engine: 'pure-js',
    tokenVersion: TOKEN_VERSION,
    payload: claims.payload,
  };
}

/**
 * Universal offline Ed25519 license verifier.
 * Uses native `globalThis.crypto.subtle` (`Ed25519`) when available, and automatically
 * falls back to `verifyLicensePureJS` in `file://` or legacy non-secure contexts.
 */
export async function verifyLicense(token, publicKeyInput, options = {}) {
  const { allowFallback = true, forcePureJS = false } = options;
  if (forcePureJS) {
    return verifyLicensePureJS(token, publicKeyInput, options);
  }

  const env = parseTokenEnvelope(token);
  if (!env.ok) return { valid: false, engine: 'webcrypto', code: env.code, reason: env.reason };

  let pubKeyBytes;
  try {
    pubKeyBytes = parsePublicKeyToRaw(publicKeyInput);
  } catch (err) {
    return { valid: false, engine: 'webcrypto', code: 'INVALID_PUBLIC_KEY', reason: err.message };
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    if (!allowFallback) {
      return {
        valid: false,
        engine: 'webcrypto',
        code: 'WEBCRYPTO_UNAVAILABLE',
        reason: 'crypto.subtle is unavailable and pure-JS fallback is disabled',
      };
    }
    return verifyLicensePureJS(token, pubKeyBytes, options);
  }

  let cryptoKey;
  try {
    cryptoKey = await subtle.importKey('raw', pubKeyBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch (err) {
    if (allowFallback && (err?.name === 'NotSupportedError' || /Ed25519/i.test(String(err)))) {
      return verifyLicensePureJS(token, pubKeyBytes, options);
    }
    return {
      valid: false,
      engine: 'webcrypto',
      code: 'INVALID_PUBLIC_KEY',
      reason: `Failed to import Ed25519 public key: ${err.message}`,
    };
  }

  let sigOk = false;
  try {
    sigOk = await subtle.verify(
      { name: 'Ed25519' },
      cryptoKey,
      env.signatureBytes,
      env.signingInputBytes,
    );
  } catch (err) {
    if (allowFallback && (err?.name === 'NotSupportedError' || /Ed25519/i.test(String(err)))) {
      return verifyLicensePureJS(token, pubKeyBytes, options);
    }
    return {
      valid: false,
      engine: 'webcrypto',
      code: 'INVALID_SIGNATURE',
      reason: `Ed25519 verification error: ${err.message}`,
    };
  }

  if (!sigOk) {
    return {
      valid: false,
      engine: 'webcrypto',
      code: 'INVALID_SIGNATURE',
      reason: 'Ed25519 signature verification failed',
    };
  }

  const claims = validateClaims(env.payload, options);
  if (!claims.ok) {
    return { valid: false, engine: 'webcrypto', code: claims.code, reason: claims.reason };
  }

  return {
    valid: true,
    engine: 'webcrypto',
    tokenVersion: TOKEN_VERSION,
    payload: claims.payload,
  };
}
