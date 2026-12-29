/**
 * Hypnotic Assembly LLC — Shared Agent OS Kernel Contract (`HA-EVIDENCE-v1`)
 *
 * Universal ESM (Node.js 22+, modern browsers, Cloudflare Workers, air-gapped `file://`):
 *   - Zero npm dependencies, zero network egress (`connect-src 'none'`).
 *   - Reuses RFC 8032 Pure-JS BigInt Ed25519 + WebCrypto primitives from
 *     `../../ed25519-license/src/ed25519-license.mjs` (zero runtime duplication, zero hardcoded keys).
 *   - Canonical deep-sorted JSON serialization, pure-JS FIPS 180-4 SHA-256, deterministic Merkle root.
 *   - Hard Privacy & Zero-Secret Firewall (rejects forbidden fields + secret/email patterns).
 *   - Cross-pillar receipt chain & bundle signing/verification across W-02, W-03, W-14, W-20,
 *     HA-IDEATION-v1, and TAXSAFE.
 *   - Air-gapped single-file HTML auditor verifier generator with strict CSP3.
 */

import {
  ed25519VerifyPureJS,
  parsePublicKeyToRaw,
  generateKeypair,
  bytesToBase64,
  bytesToBase64Url,
  base64ToBytes,
  base64UrlToBytes,
} from './ed25519-license.mjs';

export const SPEC_VERSION = 'HA-EVIDENCE-v1';
export const GENESIS_PREV_HASH = '0'.repeat(64);

export const SUPPORTED_PILLARS = Object.freeze({
  'W-02': 'forgeproof',
  'W-03': 'vciso-os',
  'W-14': 'rulefile-gate',
  'W-20': 'mcp-mesh',
  'HA-IDEATION-v1': 'ideate',
  TAXSAFE: 'taxsafe-local',
});

export const ALLOWED_VERDICTS = Object.freeze([
  'PASS',
  'WARN',
  'FAIL',
  'BLOCKED',
  'ATTESTED',
  'SEALED',
]);

const VERDICT_SET = new Set(ALLOWED_VERDICTS);
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const HEX_128_RE = /^[0-9a-f]{128}$/i;
const TEXT_ENCODER = new TextEncoder();

// RFC 8410 ASN.1 DER prefix for Ed25519 PKCS#8 private keys
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

// ============================================================================
// Hex & Ed25519 Key / Signature Helpers (Delegating to ed25519-license)
// ============================================================================

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function prefixEquals(bytes, prefix) {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function pemToDer(pem, label) {
  const regex = new RegExp(`-----BEGIN ${label}-----([\\s\\S]+?)-----END ${label}-----`);
  const match = regex.exec(pem);
  if (!match) {
    throw new Error(`Invalid PEM block for ${label}`);
  }
  return base64ToBytes(match[1]);
}

/**
 * Parses an Ed25519 public key from 64-char hex, raw 32-byte Uint8Array,
 * 44-byte SPKI DER, PEM, Base64/Base64URL, or OKP JWK into a 32-byte Uint8Array.
 */
export function parsePublicKeyBytes(publicKeyInput) {
  if (typeof publicKeyInput === 'string') {
    const trimmed = publicKeyInput.trim();
    if (HEX_64_RE.test(trimmed)) {
      return hexToBytes(trimmed);
    }
  }
  return parsePublicKeyToRaw(publicKeyInput);
}

/**
 * Parses a 64-byte Ed25519 signature from Uint8Array, 128-char hex, or Base64/Base64URL.
 */
export function parseSignatureBytes(signatureInput) {
  if (signatureInput instanceof Uint8Array) {
    if (signatureInput.length !== 64) {
      throw new Error('Ed25519 signature must be exactly 64 bytes');
    }
    return new Uint8Array(signatureInput);
  }
  if (typeof signatureInput === 'string') {
    const trimmed = signatureInput.trim();
    if (HEX_128_RE.test(trimmed)) {
      return hexToBytes(trimmed);
    }
    const decoded = base64ToBytes(trimmed);
    if (decoded.length !== 64) {
      throw new Error('Ed25519 signature must decode to exactly 64 bytes');
    }
    return decoded;
  }
  throw new Error('Unsupported Ed25519 signature format');
}

async function importEd25519PrivateKey(privateKeyInput) {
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
    } else if (/^[0-9a-fA-F]{64}$/.test(trimmed) || /^[0-9a-fA-F]{96}$/.test(trimmed)) {
      bytes = hexToBytes(trimmed);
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
 * Generates an ephemeral Ed25519 keypair (delegating to ed25519-license) with hex helpers.
 * For dev/CLI/tests only — NEVER commit production private keys to git.
 */
export async function generateEvidenceKeypair() {
  const kp = await generateKeypair();
  return {
    ...kp,
    publicKeyHex: bytesToHex(kp.publicKeyRaw),
    privateKeySeedHex: bytesToHex(kp.privateKeyPkcs8.slice(16)),
  };
}

/**
 * Signs arbitrary bytes using WebCrypto Ed25519.
 */
export async function signEd25519Detached(messageBytes, privateKeyInput) {
  const key = await importEd25519PrivateKey(privateKeyInput);
  const msg = messageBytes instanceof Uint8Array ? messageBytes : TEXT_ENCODER.encode(String(messageBytes));
  const sigBuf = await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, key, msg);
  const signatureBytes = new Uint8Array(sigBuf);
  return {
    signatureBytes,
    signatureHex: bytesToHex(signatureBytes),
    signatureBase64Url: bytesToBase64Url(signatureBytes),
  };
}

/**
 * Universal dual-engine Ed25519 detached signature verifier:
 *   - Uses WebCrypto `crypto.subtle` (`Ed25519`) when available.
 *   - Supports forced or automatic fallback to RFC 8032 pure-JS BigInt (`ed25519VerifyPureJS`)
 *     from `ed25519-license.mjs` for air-gapped `file://` non-secure contexts.
 */
export async function verifyEd25519Detached(
  signatureInput,
  messageBytes,
  publicKeyInput,
  { forcePureJS = false, allowFallback = true } = {},
) {
  let sigBytes;
  let pubKeyBytes;
  try {
    sigBytes = parseSignatureBytes(signatureInput);
  } catch (err) {
    return { valid: false, engine: forcePureJS ? 'pure-js' : 'webcrypto', reason: err.message };
  }
  try {
    pubKeyBytes = parsePublicKeyBytes(publicKeyInput);
  } catch (err) {
    return { valid: false, engine: forcePureJS ? 'pure-js' : 'webcrypto', reason: err.message };
  }

  const msg = messageBytes instanceof Uint8Array ? messageBytes : TEXT_ENCODER.encode(String(messageBytes));

  if (forcePureJS) {
    const valid = ed25519VerifyPureJS(sigBytes, msg, pubKeyBytes);
    return {
      valid,
      engine: 'pure-js',
      reason: valid ? null : 'Ed25519 signature verification failed (pure-js)',
    };
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    if (!allowFallback) {
      return {
        valid: false,
        engine: 'webcrypto',
        reason: 'crypto.subtle is unavailable and pure-JS fallback is disabled',
      };
    }
    const valid = ed25519VerifyPureJS(sigBytes, msg, pubKeyBytes);
    return {
      valid,
      engine: 'pure-js',
      reason: valid ? null : 'Ed25519 signature verification failed (pure-js fallback)',
    };
  }

  try {
    const cryptoKey = await subtle.importKey('raw', pubKeyBytes, { name: 'Ed25519' }, false, ['verify']);
    const valid = await subtle.verify({ name: 'Ed25519' }, cryptoKey, sigBytes, msg);
    return {
      valid,
      engine: 'webcrypto',
      reason: valid ? null : 'Ed25519 signature verification failed (webcrypto)',
    };
  } catch (err) {
    if (allowFallback && (err?.name === 'NotSupportedError' || /Ed25519/i.test(String(err)))) {
      const valid = ed25519VerifyPureJS(sigBytes, msg, pubKeyBytes);
      return {
        valid,
        engine: 'pure-js',
        reason: valid ? null : 'Ed25519 signature verification failed (pure-js fallback)',
      };
    }
    return {
      valid: false,
      engine: 'webcrypto',
      reason: `Ed25519 verification error: ${err.message}`,
    };
  }
}

// ============================================================================
// Pure-JS FIPS 180-4 SHA-256, Canonical JSON & Deterministic Merkle Root
// ============================================================================

/**
 * Pure-JS FIPS 180-4 SHA-256 returning 64-char lowercase hex.
 * Self-contained (zero closure deps) so it works identically in Node 22, browsers, and `file://`.
 */
export function sha256Hex(input) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  let msg;
  if (typeof input === 'string') {
    msg = new TextEncoder().encode(input);
  } else if (input instanceof Uint8Array) {
    msg = input;
  } else if (input instanceof ArrayBuffer) {
    msg = new Uint8Array(input);
  } else {
    throw new Error('sha256Hex input must be a string, Uint8Array, or ArrayBuffer');
  }

  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;

  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  padded[paddedLen - 8] = (hi >>> 24) & 0xff;
  padded[paddedLen - 7] = (hi >>> 16) & 0xff;
  padded[paddedLen - 6] = (hi >>> 8) & 0xff;
  padded[paddedLen - 5] = hi & 0xff;
  padded[paddedLen - 4] = (lo >>> 24) & 0xff;
  padded[paddedLen - 3] = (lo >>> 16) & 0xff;
  padded[paddedLen - 2] = (lo >>> 8) & 0xff;
  padded[paddedLen - 1] = lo & 0xff;

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Int32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4;
      w[i] =
        ((padded[p] << 24) |
          (padded[p + 1] << 16) |
          (padded[p + 2] << 8) |
          padded[p + 3]) |
        0;
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const w2 = w[i - 2];
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }

    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
    h5 = (h5 + f) | 0;
    h6 = (h6 + g) | 0;
    h7 = (h7 + h) | 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => (v >>> 0).toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Deterministic canonical JSON serialization with deep lexicographical key sorting.
 */
export function canonicalJson(value) {
  function normalize(node) {
    if (node === null || typeof node === 'boolean' || typeof node === 'string') {
      return node;
    }
    if (typeof node === 'number') {
      if (!Number.isFinite(node)) {
        throw new Error('canonicalJson does not allow NaN or Infinity');
      }
      return Object.is(node, -0) ? 0 : node;
    }
    if (typeof node === 'bigint') {
      throw new Error('canonicalJson does not allow BigInt values');
    }
    if (Array.isArray(node)) {
      return node.map((item) => (item === undefined ? null : normalize(item)));
    }
    if (typeof node === 'object') {
      const sorted = {};
      const keys = Object.keys(node).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const k of keys) {
        if (node[k] !== undefined) {
          sorted[k] = normalize(node[k]);
        }
      }
      return sorted;
    }
    throw new Error(`canonicalJson encountered unsupported type: ${typeof node}`);
  }
  return JSON.stringify(normalize(value));
}

/**
 * Computes a deterministic SHA-256 Merkle root over an ordered array of 64-char hex hashes.
 * Odd leaf/node counts duplicate the last node at that level; parent = sha256(`${left}:${right}`).
 * Empty list returns SHA-256("") (`e3b0c442...`).
 */
export function computeMerkleRoot(hashes) {
  if (!Array.isArray(hashes)) {
    throw new Error('computeMerkleRoot requires an array of SHA-256 hex hashes');
  }
  if (hashes.length === 0) {
    return sha256Hex('');
  }
  let level = hashes.map((h, idx) => {
    if (typeof h !== 'string' || !/^[0-9a-f]{64}$/i.test(h)) {
      throw new Error(`computeMerkleRoot invalid SHA-256 hex hash at index ${idx}`);
    }
    return h.toLowerCase();
  });

  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(`${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

// ============================================================================
// Privacy & Zero-Secret Firewall
// ============================================================================

const FORBIDDEN_FIELD_CANONICAL = new Set([
  'sourcecode',
  'rawprompt',
  'rawdiff',
  'rawpii',
  'secret',
  'password',
  'passwd',
  'token',
  'privatekey',
  'apikey',
  'accesstoken',
  'refreshtoken',
  'clientsecret',
]);

const SECRET_VALUE_PATTERNS = Object.freeze([
  { code: 'GITHUB_CLASSIC_TOKEN', regex: /\bghp_[A-Za-z0-9_]{6,}/ },
  { code: 'GITHUB_FINE_GRAINED_TOKEN', regex: /\bgithub_pat_[A-Za-z0-9_]{8,}/ },
  { code: 'STRIPE_LIVE_KEY', regex: /\bsk_live_[A-Za-z0-9_]{6,}/ },
  { code: 'AWS_ACCESS_KEY_ID', regex: /\bAKIA[0-9A-Z]{12,}/ },
  { code: 'PRIVATE_KEY_BLOCK', regex: /BEGIN[\sA-Z0-9-]{0,32}PRIVATE KEY/i },
  { code: 'APIFY_API_TOKEN', regex: /\bapify_api_[A-Za-z0-9]{10,}/ },
  { code: 'BEARER_TOKEN', regex: /\bBearer\s+[A-Za-z0-9._-]{16,}/ },
  { code: 'EMAIL_ADDRESS_PII', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
]);

function normalizeFieldKey(key) {
  return String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * Recursively scans any evidence or policy object for forbidden keys and secret/PII patterns.
 * Never echoes matched secret content in violation reasons.
 */
export function scanEvidencePrivacy(obj) {
  const violations = [];
  const seen = new WeakSet();

  function walk(node, path) {
    if (node === null || node === undefined) return;
    if (typeof node === 'string') {
      for (const rule of SECRET_VALUE_PATTERNS) {
        if (rule.regex.test(node)) {
          violations.push({
            code: rule.code,
            path,
            reason: `Forbidden secret or PII pattern (${rule.code}) detected at ${path}`,
          });
        }
      }
      return;
    }
    if (typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walk(node[i], `${path}[${i}]`);
      }
      return;
    }

    for (const [key, val] of Object.entries(node)) {
      const childPath = path ? `${path}.${key}` : key;
      const normKey = normalizeFieldKey(key);
      if (FORBIDDEN_FIELD_CANONICAL.has(normKey)) {
        violations.push({
          code: 'FORBIDDEN_FIELD',
          path: childPath,
          reason: `Forbidden field "${key}" is prohibited in zero-egress evidence/policy artifacts`,
        });
      }
      for (const rule of SECRET_VALUE_PATTERNS) {
        if (rule.regex.test(key)) {
          violations.push({
            code: rule.code,
            path: childPath,
            reason: `Forbidden secret or PII pattern (${rule.code}) detected in key name at ${childPath}`,
          });
        }
      }
      walk(val, childPath);
    }
  }

  walk(obj, '$');
  return { safe: violations.length === 0, violations };
}

/**
 * Throws a structured Error (`code = 'PRIVACY_FIREWALL_VIOLATION'`) if any forbidden field
 * or secret/PII pattern is present.
 */
export function assertEvidencePrivacySafe(obj) {
  const result = scanEvidencePrivacy(obj);
  if (!result.safe) {
    const summary = result.violations.map((v) => `[${v.code}] ${v.path}`).join('; ');
    const err = new Error(`Privacy & Zero-Secret Firewall rejected payload: ${summary}`);
    err.code = 'PRIVACY_FIREWALL_VIOLATION';
    err.violations = result.violations;
    throw err;
  }
  return true;
}

// ============================================================================
// Cross-Pillar Receipt & Bundle Builder / Signer / Verifier (`HA-EVIDENCE-v1`)
// ============================================================================

function assertIsoTimestamp(value, fieldName) {
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
    throw new Error(`${fieldName} must be a valid ISO-8601 timestamp string`);
  }
  return value;
}

function validateReceiptStructure(receipt) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    return { ok: false, reason: 'Receipt must be a plain object' };
  }
  if (receipt.specVersion !== SPEC_VERSION) {
    return { ok: false, reason: `Expected specVersion "${SPEC_VERSION}"` };
  }
  const expectedEmitter = SUPPORTED_PILLARS[receipt.pillar];
  if (!expectedEmitter) {
    return { ok: false, reason: `Unsupported pillar "${String(receipt.pillar ?? '')}"` };
  }
  if (receipt.emitter !== expectedEmitter) {
    return {
      ok: false,
      reason: `Emitter "${String(receipt.emitter ?? '')}" does not match pillar "${receipt.pillar}" (expected "${expectedEmitter}")`,
    };
  }
  if (typeof receipt.receiptId !== 'string' || receipt.receiptId.trim().length === 0) {
    return { ok: false, reason: 'Receipt requires a non-empty receiptId' };
  }
  if (typeof receipt.timestamp !== 'string' || Number.isNaN(Date.parse(receipt.timestamp))) {
    return { ok: false, reason: 'Receipt requires a valid ISO-8601 timestamp' };
  }
  if (typeof receipt.actor !== 'string' || receipt.actor.trim().length === 0) {
    return { ok: false, reason: 'Receipt requires a non-empty actor' };
  }
  if (typeof receipt.action !== 'string' || receipt.action.trim().length === 0) {
    return { ok: false, reason: 'Receipt requires a non-empty action' };
  }
  if (!VERDICT_SET.has(receipt.verdict)) {
    return { ok: false, reason: `Invalid verdict "${String(receipt.verdict ?? '')}"` };
  }
  if (typeof receipt.prevHash !== 'string' || !HEX_64_RE.test(receipt.prevHash)) {
    return { ok: false, reason: 'Receipt prevHash must be a 64-char SHA-256 hex digest' };
  }
  if (typeof receipt.receiptHash !== 'string' || !HEX_64_RE.test(receipt.receiptHash)) {
    return { ok: false, reason: 'Receipt receiptHash must be a 64-char SHA-256 hex digest' };
  }
  return { ok: true };
}

function stripKey(obj, keyToOmit) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k !== keyToOmit) out[k] = v;
  }
  return out;
}

/**
 * Builds a privacy-firewalled, SHA-256 hash-chained `HA-EVIDENCE-v1` receipt.
 */
export function createEvidenceReceipt(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('createEvidenceReceipt requires a plain object input');
  }

  assertEvidencePrivacySafe(input);

  const pillar = typeof input.pillar === 'string' ? input.pillar.trim() : '';
  const canonicalEmitter = SUPPORTED_PILLARS[pillar];
  if (!canonicalEmitter) {
    throw new Error(
      `Unsupported pillar "${pillar}". Allowed pillars: ${Object.keys(SUPPORTED_PILLARS).join(', ')}`,
    );
  }

  const emitter = input.emitter ? String(input.emitter).trim() : canonicalEmitter;
  if (emitter !== canonicalEmitter) {
    throw new Error(`Emitter "${emitter}" does not match pillar "${pillar}" (expected "${canonicalEmitter}")`);
  }

  const timestamp = assertIsoTimestamp(input.timestamp ?? new Date().toISOString(), 'timestamp');
  const actor = typeof input.actor === 'string' ? input.actor.trim() : '';
  if (!actor) throw new Error('Receipt requires a non-empty "actor"');

  const action = typeof input.action === 'string' ? input.action.trim() : '';
  if (!action) throw new Error('Receipt requires a non-empty "action"');

  const verdict = typeof input.verdict === 'string' ? input.verdict.trim().toUpperCase() : 'PASS';
  if (!VERDICT_SET.has(verdict)) {
    throw new Error(`Unsupported verdict "${verdict}". Allowed: ${ALLOWED_VERDICTS.join(', ')}`);
  }

  const prevHash = (input.prevHash ?? GENESIS_PREV_HASH).toLowerCase();
  if (!HEX_64_RE.test(prevHash)) {
    throw new Error('prevHash must be a 64-char lowercase SHA-256 hex digest');
  }

  const baseForId = { pillar, emitter, timestamp, actor, action, verdict, prevHash };
  const receiptId =
    typeof input.receiptId === 'string' && input.receiptId.trim().length > 0
      ? input.receiptId.trim()
      : `rcpt-${pillar.toLowerCase().replace(/[^a-z0-9]/g, '')}-${sha256Hex(canonicalJson(baseForId)).slice(0, 12)}`;

  const body = {
    specVersion: SPEC_VERSION,
    receiptId,
    pillar,
    emitter,
    timestamp,
    actor,
    action,
    verdict,
    prevHash,
  };

  if (input.artifactSha256 !== undefined) {
    if (typeof input.artifactSha256 !== 'string' || !HEX_64_RE.test(input.artifactSha256)) {
      throw new Error('artifactSha256 must be a 64-char SHA-256 hex string');
    }
    body.artifactSha256 = input.artifactSha256.toLowerCase();
  }
  if (input.controls !== undefined) {
    if (!Array.isArray(input.controls) || !input.controls.every((c) => typeof c === 'string' && c.trim().length > 0)) {
      throw new Error('controls must be an array of non-empty strings');
    }
    body.controls = input.controls.map((c) => c.trim());
  }
  if (input.summary !== undefined) {
    if (typeof input.summary !== 'string') throw new Error('summary must be a string');
    body.summary = input.summary.trim();
  }
  if (input.policyRef !== undefined) {
    if (!input.policyRef || typeof input.policyRef !== 'object' || Array.isArray(input.policyRef)) {
      throw new Error('policyRef must be a plain object');
    }
    body.policyRef = input.policyRef;
  }
  if (input.metrics !== undefined) {
    if (!input.metrics || typeof input.metrics !== 'object' || Array.isArray(input.metrics)) {
      throw new Error('metrics must be a plain object');
    }
    body.metrics = input.metrics;
  }
  if (input.metadata !== undefined) {
    if (!input.metadata || typeof input.metadata !== 'object' || Array.isArray(input.metadata)) {
      throw new Error('metadata must be a plain object');
    }
    body.metadata = input.metadata;
  }

  assertEvidencePrivacySafe(body);
  const receiptHash = sha256Hex(canonicalJson(body));
  return { ...body, receiptHash };
}

/**
 * Aggregates an ordered chain of `HA-EVIDENCE-v1` receipts into a deterministic Merkle bundle.
 */
export function createEvidenceBundle(receipts, options = {}) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    throw new Error('createEvidenceBundle requires a non-empty array of HA-EVIDENCE-v1 receipts');
  }

  const anchorPrevHash = (options.anchorPrevHash ?? GENESIS_PREV_HASH).toLowerCase();
  if (!HEX_64_RE.test(anchorPrevHash)) {
    throw new Error('anchorPrevHash must be a 64-char SHA-256 hex digest');
  }

  let expectedPrev = anchorPrevHash;
  const leafHashes = [];

  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    const check = validateReceiptStructure(r);
    if (!check.ok) {
      throw new Error(`Invalid receipt at index ${i}: ${check.reason}`);
    }
    assertEvidencePrivacySafe(r);
    if (r.prevHash.toLowerCase() !== expectedPrev) {
      throw new Error(
        `Hash chain break at receipt index ${i}: expected prevHash ${expectedPrev}, got ${r.prevHash}`,
      );
    }
    const recomputed = sha256Hex(canonicalJson(stripKey(r, 'receiptHash')));
    if (recomputed !== r.receiptHash.toLowerCase()) {
      throw new Error(
        `Receipt digest mismatch at index ${i}: expected ${recomputed}, got ${r.receiptHash}`,
      );
    }
    leafHashes.push(recomputed);
    expectedPrev = recomputed;
  }

  const merkleRoot = computeMerkleRoot(leafHashes);
  const createdAt = assertIsoTimestamp(options.createdAt ?? new Date().toISOString(), 'createdAt');
  const issuer = typeof options.issuer === 'string' && options.issuer.trim() ? options.issuer.trim() : 'hypnotic-assembly';
  const bundleId =
    typeof options.bundleId === 'string' && options.bundleId.trim()
      ? options.bundleId.trim()
      : `ha-bundle-${merkleRoot.slice(0, 16)}`;

  const bundleCore = {
    specVersion: SPEC_VERSION,
    bundleId,
    createdAt,
    issuer,
    pillars: [...new Set(receipts.map((r) => r.pillar))],
    receiptCount: receipts.length,
    merkleRoot,
    receipts,
  };

  if (options.anchorPrevHash) {
    bundleCore.anchorPrevHash = anchorPrevHash;
  }
  if (options.policyBindings !== undefined) {
    bundleCore.policyBindings = options.policyBindings;
  }
  if (options.metadata !== undefined) {
    bundleCore.metadata = options.metadata;
  }

  assertEvidencePrivacySafe(bundleCore);
  const bundleDigest = sha256Hex(canonicalJson(bundleCore));

  return {
    ...bundleCore,
    bundleDigest,
  };
}

/**
 * Signs an `HA-EVIDENCE-v1` bundle with Ed25519 over `HA-EVIDENCE-v1:<bundleDigest>`.
 */
export async function signEvidenceBundle(bundle, privateKeyInput, options = {}) {
  const precheck = await verifyEvidenceBundle(bundle, null, { requireSignature: false });
  if (!precheck.valid) {
    throw new Error(`Cannot sign invalid evidence bundle: ${precheck.errors.join('; ')}`);
  }

  const unsignedBundle = stripKey(bundle, 'signature');
  const signingPayload = TEXT_ENCODER.encode(`${SPEC_VERSION}:${unsignedBundle.bundleDigest}`);
  const { signatureHex, signatureBase64Url } = await signEd25519Detached(signingPayload, privateKeyInput);

  const signature = {
    algorithm: 'Ed25519',
    domain: SPEC_VERSION,
    signedAt: assertIsoTimestamp(options.signedAt ?? new Date().toISOString(), 'signedAt'),
    signatureHex,
    signatureBase64Url,
  };

  if (options.keyId) {
    signature.keyId = String(options.keyId).trim();
  }
  if (options.publicKey) {
    signature.publicKeyHex = bytesToHex(parsePublicKeyBytes(options.publicKey));
  }

  const signed = { ...unsignedBundle, signature };
  assertEvidencePrivacySafe(signed);
  return signed;
}

/**
 * Verifies an `HA-EVIDENCE-v1` bundle:
 *   1. Privacy & Zero-Secret Firewall (zero forbidden fields / secret / email leaks)
 *   2. Cross-pillar receipt schema & SHA-256 `prevHash -> receiptHash` chain integrity
 *   3. Deterministic Merkle root integrity
 *   4. Canonical `bundleDigest` integrity
 *   5. Ed25519 detached signature via WebCrypto or RFC 8032 Pure-JS BigInt fallback
 */
export async function verifyEvidenceBundle(bundle, publicKeyInput = null, options = {}) {
  const { forcePureJS = false, allowFallback = true, requireSignature = false } = options;
  const errors = [];

  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return {
      valid: false,
      specVersion: SPEC_VERSION,
      bundleId: null,
      receiptCount: 0,
      checks: {
        privacy: { ok: false, violations: [] },
        chain: { ok: false, brokenIndex: -1, reason: 'Bundle must be a plain object' },
        merkle: { ok: false, expected: null, actual: null },
        digest: { ok: false, expected: null, actual: null },
        signature: { ok: false, present: false, engine: null, keyTrust: 'none', reason: 'Invalid bundle' },
      },
      errors: ['Bundle must be a plain object'],
    };
  }

  if (bundle.specVersion !== SPEC_VERSION) {
    errors.push(`Unsupported specVersion "${String(bundle.specVersion ?? '')}" (expected "${SPEC_VERSION}")`);
  }

  // 1. Privacy & Zero-Secret Firewall
  const privacy = scanEvidencePrivacy(bundle);
  if (!privacy.safe) {
    errors.push(
      `PRIVACY_FIREWALL_VIOLATION: ${privacy.violations.map((v) => `[${v.code}] ${v.path}`).join('; ')}`,
    );
  }

  // 2. Receipt chain integrity
  const receipts = Array.isArray(bundle.receipts) ? bundle.receipts : [];
  let chainOk = receipts.length > 0;
  let brokenIndex = -1;
  let chainReason = receipts.length === 0 ? 'Bundle contains no receipts' : null;
  const leafHashes = [];

  const anchorPrevHash =
    typeof bundle.anchorPrevHash === 'string' && HEX_64_RE.test(bundle.anchorPrevHash)
      ? bundle.anchorPrevHash.toLowerCase()
      : GENESIS_PREV_HASH;

  let expectedPrev = anchorPrevHash;
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    const structCheck = validateReceiptStructure(r);
    if (!structCheck.ok) {
      chainOk = false;
      brokenIndex = i;
      chainReason = `Receipt[${i}] invalid: ${structCheck.reason}`;
      break;
    }
    if (r.prevHash.toLowerCase() !== expectedPrev) {
      chainOk = false;
      brokenIndex = i;
      chainReason = `Receipt[${i}] prevHash mismatch`;
      break;
    }
    const recomputed = sha256Hex(canonicalJson(stripKey(r, 'receiptHash')));
    if (recomputed !== r.receiptHash.toLowerCase()) {
      chainOk = false;
      brokenIndex = i;
      chainReason = `Receipt[${i}] receiptHash tamper detected`;
      break;
    }
    leafHashes.push(recomputed);
    expectedPrev = recomputed;
  }
  if (!chainOk) {
    errors.push(`CHAIN_INVALID: ${chainReason}`);
  }

  // 3. Merkle root check
  let expectedMerkle = null;
  let merkleOk = false;
  if (chainOk && leafHashes.length === receipts.length) {
    expectedMerkle = computeMerkleRoot(leafHashes);
    merkleOk =
      typeof bundle.merkleRoot === 'string' &&
      bundle.merkleRoot.toLowerCase() === expectedMerkle;
  }
  if (!merkleOk) {
    errors.push('MERKLE_ROOT_MISMATCH: Computed Merkle root does not match bundle.merkleRoot');
  }

  // 4. Bundle digest check
  const bundleCore = stripKey(stripKey(bundle, 'signature'), 'bundleDigest');
  let expectedDigest = null;
  let digestOk = false;
  try {
    expectedDigest = sha256Hex(canonicalJson(bundleCore));
    digestOk =
      typeof bundle.bundleDigest === 'string' &&
      bundle.bundleDigest.toLowerCase() === expectedDigest;
  } catch (err) {
    errors.push(`BUNDLE_DIGEST_ERROR: ${err.message}`);
  }
  if (!digestOk) {
    errors.push('BUNDLE_DIGEST_MISMATCH: Canonical bundle digest does not match bundle.bundleDigest');
  }

  // 5. Ed25519 signature check
  const hasSignature = Boolean(bundle.signature && typeof bundle.signature === 'object');
  const sigCheck = {
    ok: !requireSignature && !hasSignature && !publicKeyInput,
    present: hasSignature,
    engine: null,
    keyTrust: 'none',
    reason: null,
  };

  if (hasSignature || requireSignature || publicKeyInput) {
    if (!hasSignature) {
      sigCheck.ok = false;
      sigCheck.reason = 'Bundle is unsigned but signature verification was requested';
      errors.push(`SIGNATURE_MISSING: ${sigCheck.reason}`);
    } else if (bundle.signature.algorithm !== 'Ed25519') {
      sigCheck.ok = false;
      sigCheck.reason = `Unsupported signature algorithm "${String(bundle.signature.algorithm ?? '')}"`;
      errors.push(`SIGNATURE_INVALID: ${sigCheck.reason}`);
    } else {
      const sigValue = bundle.signature.signatureHex || bundle.signature.signatureBase64Url;
      const embeddedPubHex = bundle.signature.publicKeyHex || null;
      let effectiveKey = publicKeyInput;

      if (publicKeyInput && embeddedPubHex) {
        try {
          const pinnedHex = bytesToHex(parsePublicKeyBytes(publicKeyInput));
          if (pinnedHex !== embeddedPubHex.toLowerCase()) {
            sigCheck.ok = false;
            sigCheck.keyTrust = 'pinned-pubkey';
            sigCheck.reason = 'Pinned public key does not match bundle.signature.publicKeyHex';
            errors.push(`PUBLIC_KEY_MISMATCH: ${sigCheck.reason}`);
            effectiveKey = null;
          }
        } catch (err) {
          sigCheck.ok = false;
          sigCheck.reason = err.message;
          errors.push(`INVALID_PUBLIC_KEY: ${err.message}`);
          effectiveKey = null;
        }
      } else if (!publicKeyInput && embeddedPubHex) {
        effectiveKey = embeddedPubHex;
        sigCheck.keyTrust = 'self-asserted-embedded';
      } else if (publicKeyInput) {
        sigCheck.keyTrust = 'pinned-pubkey';
      }

      if (effectiveKey && sigCheck.reason === null) {
        if (publicKeyInput) sigCheck.keyTrust = 'pinned-pubkey';
        const signingPayload = TEXT_ENCODER.encode(`${SPEC_VERSION}:${String(bundle.bundleDigest ?? '')}`);
        const res = await verifyEd25519Detached(sigValue, signingPayload, effectiveKey, {
          forcePureJS,
          allowFallback,
        });
        sigCheck.ok = res.valid;
        sigCheck.engine = res.engine;
        sigCheck.reason = res.reason;
        if (!res.valid) {
          errors.push(`SIGNATURE_INVALID: ${res.reason}`);
        }
      } else if (!effectiveKey && sigCheck.reason === null) {
        sigCheck.ok = false;
        sigCheck.reason = 'No public key provided or embedded for signature verification';
        errors.push(`PUBLIC_KEY_REQUIRED: ${sigCheck.reason}`);
      }
    }
  }

  return {
    valid: errors.length === 0 && privacy.safe && chainOk && merkleOk && digestOk && sigCheck.ok,
    specVersion: SPEC_VERSION,
    bundleId: typeof bundle.bundleId === 'string' ? bundle.bundleId : null,
    receiptCount: receipts.length,
    checks: {
      privacy: { ok: privacy.safe, violations: privacy.violations },
      chain: { ok: chainOk, brokenIndex, reason: chainReason },
      merkle: { ok: merkleOk, expected: expectedMerkle, actual: bundle.merkleRoot ?? null },
      digest: { ok: digestOk, expected: expectedDigest, actual: bundle.bundleDigest ?? null },
      signature: sigCheck,
    },
    errors,
  };
}

// ============================================================================
// Air-Gapped Offline HTML Auditor Verifier Generator (Strict CSP3, Zero URLs)
// ============================================================================

export const AIRGAPPED_CSP3 =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; connect-src 'none'; object-src 'none';";

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForInlineScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Generates a single self-contained, air-gapped HTML auditor verifier (`verify-proof.html`).
 *   - Strict CSP3 (`default-src 'none'`, `connect-src 'none'`, `base-uri 'none'`, `form-action 'none'`).
 *   - Zero external URLs, zero CDNs, zero telemetry.
 *   - Re-verifies SHA-256 chain, Merkle root, canonical bundleDigest, and Ed25519 signature
 *     (WebCrypto primary + pure-JS BigInt RFC 8032 fallback for `file://` non-secure contexts)
 *     on initial load AND via offline drag-and-drop / file picker JSON re-verification.
 */
export function generateOfflineVerifierHtml(bundle, options = {}) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    throw new Error('generateOfflineVerifierHtml requires an HA-EVIDENCE-v1 bundle object');
  }
  assertEvidencePrivacySafe(bundle);

  const title = escapeHtml(options.title || `HA-EVIDENCE-v1 Offline Auditor Verifier — ${bundle.bundleId || 'Bundle'}`);
  let pinnedPubKeyHex = '';
  if (options.publicKey) {
    pinnedPubKeyHex = bytesToHex(parsePublicKeyBytes(options.publicKey));
  } else if (bundle.signature?.publicKeyHex && HEX_64_RE.test(bundle.signature.publicKeyHex)) {
    pinnedPubKeyHex = bundle.signature.publicKeyHex.toLowerCase();
  }

  const embeddedBundleJson = safeJsonForInlineScript(bundle);
  const embeddedPubKeyJson = safeJsonForInlineScript(pinnedPubKeyHex);

  const inlineScript = `(function () {
  'use strict';
  const SPEC_VERSION = 'HA-EVIDENCE-v1';
  const GENESIS_PREV_HASH = '0'.repeat(64);
  const SUPPORTED_PILLARS = ${safeJsonForInlineScript(SUPPORTED_PILLARS)};
  const INITIAL_BUNDLE = ${embeddedBundleJson};
  const INITIAL_PUBKEY = ${embeddedPubKeyJson};

  ${sha256Hex.toString()}

  ${canonicalJson.toString()}

  ${computeMerkleRoot.toString()}

  function hexToBytes(hex) {
    if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
      throw new Error('Invalid hex string');
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  // Pure-JS FIPS 180-4 SHA-512 + RFC 8032 Ed25519 verifier fallback for air-gapped file:// contexts
  const M64 = 0xffffffffffffffffn;
  const S512_IV = [
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
  ];
  const S512_K = [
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
  function r64(x, n) { const b = BigInt(n); return ((x >> b) | (x << (64n - b))) & M64; }
  function sha512Offline(msg) {
    const bitLen = BigInt(msg.length) * 8n;
    const padLen = Math.ceil((msg.length + 17) / 128) * 128;
    const pad = new Uint8Array(padLen);
    pad.set(msg); pad[msg.length] = 0x80;
    let lv = bitLen;
    for (let i = padLen - 1; i >= padLen - 16 && lv > 0n; i--) { pad[i] = Number(lv & 0xffn); lv >>= 8n; }
    let [h0, h1, h2, h3, h4, h5, h6, h7] = S512_IV;
    const w = new Array(80);
    for (let off = 0; off < padLen; off += 128) {
      for (let i = 0; i < 16; i++) {
        const p = off + i * 8;
        w[i] = (BigInt(pad[p]) << 56n) | (BigInt(pad[p+1]) << 48n) | (BigInt(pad[p+2]) << 40n) | (BigInt(pad[p+3]) << 32n) |
               (BigInt(pad[p+4]) << 24n) | (BigInt(pad[p+5]) << 16n) | (BigInt(pad[p+6]) << 8n) | BigInt(pad[p+7]);
      }
      for (let i = 16; i < 80; i++) {
        const s0 = r64(w[i-15], 1) ^ r64(w[i-15], 8) ^ (w[i-15] >> 7n);
        const s1 = r64(w[i-2], 19) ^ r64(w[i-2], 61) ^ (w[i-2] >> 6n);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) & M64;
      }
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let i = 0; i < 80; i++) {
        const S1 = r64(e,14)^r64(e,18)^r64(e,41), ch = (e&f)^((~e&M64)&g);
        const t1 = (h+S1+ch+S512_K[i]+w[i]) & M64;
        const S0 = r64(a,28)^r64(a,34)^r64(a,39), maj = (a&b)^(a&c)^(b&c);
        const t2 = (S0+maj) & M64;
        h=g; g=f; f=e; e=(d+t1)&M64; d=c; c=b; b=a; a=(t1+t2)&M64;
      }
      h0=(h0+a)&M64; h1=(h1+b)&M64; h2=(h2+c)&M64; h3=(h3+d)&M64;
      h4=(h4+e)&M64; h5=(h5+f)&M64; h6=(h6+g)&M64; h7=(h7+h)&M64;
    }
    const out = new Uint8Array(64), hs = [h0,h1,h2,h3,h4,h5,h6,h7];
    for (let i = 0; i < 8; i++) { let v = hs[i]; for (let b = 7; b >= 0; b--) { out[i*8+b] = Number(v & 0xffn); v >>= 8n; } }
    return out;
  }
  const ED_P = (1n << 255n) - 19n;
  const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
  function emod(a, m = ED_P) { const r = a % m; return r >= 0n ? r : r + m; }
  function mpow(base, exp, m = ED_P) { let res = 1n, b = emod(base, m), e = exp; while (e > 0n) { if (e & 1n) res = (res * b) % m; b = (b * b) % m; e >>= 1n; } return res; }
  const ED_D = emod(-121665n * mpow(121666n, ED_P - 2n));
  const ED_D2 = emod(2n * ED_D);
  const ED_SQM1 = mpow(2n, (ED_P - 1n) >> 2n);
  const ED_P58 = (ED_P - 5n) >> 3n;
  const ED_BY = emod(4n * mpow(5n, ED_P - 2n));
  const ED_BX = (() => {
    const u = emod(ED_BY * ED_BY - 1n), v = emod(ED_D * ED_BY * ED_BY + 1n);
    const v3 = emod(v*v*v), v7 = emod(v3*v3*v);
    let x = emod(u * v3 * mpow(u * v7, ED_P58));
    if (emod(v * x * x) !== u) x = emod(x * ED_SQM1);
    if ((x & 1n) === 1n) x = ED_P - x;
    return x;
  })();
  const ED_ID = [0n, 1n, 1n, 0n];
  const ED_BASE = [ED_BX, ED_BY, 1n, emod(ED_BX * ED_BY)];
  function leBigInt(b) { let a = 0n; for (let i = b.length - 1; i >= 0; i--) a = (a << 8n) | BigInt(b[i]); return a; }
  function pAdd(p1, p2) {
    const [x1,y1,z1,t1]=p1, [x2,y2,z2,t2]=p2;
    const A=emod((y1-x1)*(y2-x2)), B=emod((y1+x1)*(y2+x2)), C=emod(t1*ED_D2*t2), D=emod(z1*2n*z2);
    const E=emod(B-A), F=emod(D-C), G=emod(D+C), H=emod(B+A);
    return [emod(E*F), emod(G*H), emod(F*G), emod(E*H)];
  }
  function pMul(p, s) { let r = ED_ID, a = p, k = s; while (k > 0n) { if (k & 1n) r = pAdd(r, a); a = pAdd(a, a); k >>= 1n; } return r; }
  function decPt(bytes) {
    if (bytes.length !== 32) return null;
    const xs = (bytes[31] >> 7) & 1, yb = new Uint8Array(bytes); yb[31] &= 0x7f;
    const y = leBigInt(yb); if (y >= ED_P) return null;
    const y2 = emod(y*y), u = emod(y2-1n), v = emod(ED_D*y2+1n), v3 = emod(v*v*v), v7 = emod(v3*v3*v);
    let x = emod(u * v3 * mpow(u * v7, ED_P58));
    const vx2 = emod(v*x*x);
    if (vx2 !== u) { if (vx2 !== emod(-u)) return null; x = emod(x * ED_SQM1); }
    if (x === 0n && xs === 1) return null;
    if (Number(x & 1n) !== xs) x = ED_P - x;
    return [x, y, 1n, emod(x * y)];
  }
  function verifyEd25519PureOffline(sigBytes, msgBytes, pubBytes) {
    if (sigBytes.length !== 64 || pubBytes.length !== 32) return false;
    const rB = sigBytes.subarray(0, 32), sB = sigBytes.subarray(32, 64), S = leBigInt(sB);
    if (S >= ED_L) return false;
    const A = decPt(pubBytes), R = decPt(rB);
    if (!A || !R) return false;
    const hi = new Uint8Array(64 + msgBytes.length);
    hi.set(rB, 0); hi.set(pubBytes, 32); hi.set(msgBytes, 64);
    const k = leBigInt(sha512Offline(hi)) % ED_L;
    const lhs = pMul(ED_BASE, S), rhs = pAdd(R, pMul(A, k));
    return emod(lhs[0]*rhs[2] - rhs[0]*lhs[2]) === 0n && emod(lhs[1]*rhs[2] - rhs[1]*lhs[2]) === 0n;
  }

  function stripField(obj, field) {
    const out = {};
    for (const [k, v] of Object.entries(obj)) { if (k !== field) out[k] = v; }
    return out;
  }

  async function verifyBundleOffline(bundle, pubKeyHex) {
    const errors = [];
    const receipts = Array.isArray(bundle && bundle.receipts) ? bundle.receipts : [];
    const rows = [];
    let chainOk = receipts.length > 0 && bundle.specVersion === SPEC_VERSION;
    let prev = (bundle && typeof bundle.anchorPrevHash === 'string' && /^[0-9a-f]{64}$/i.test(bundle.anchorPrevHash))
      ? bundle.anchorPrevHash.toLowerCase()
      : GENESIS_PREV_HASH;
    const leaves = [];

    for (let i = 0; i < receipts.length; i++) {
      const r = receipts[i];
      if (!r || typeof r !== 'object' || Array.isArray(r)) {
        chainOk = false;
        errors.push('Receipt #' + i + ' is not a valid object');
        rows.push({
          index: i,
          pillar: 'INVALID',
          emitter: '',
          timestamp: '',
          actor: '',
          action: '',
          verdict: '',
          receiptHash: '',
          chainOk: false,
        });
        continue;
      }
      const expectedEmitter = SUPPORTED_PILLARS[r.pillar];
      const recomputed = sha256Hex(canonicalJson(stripField(r, 'receiptHash')));
      const prevOk = typeof r.prevHash === 'string' && r.prevHash.toLowerCase() === prev;
      const hashOk = typeof r.receiptHash === 'string' && r.receiptHash.toLowerCase() === recomputed;
      const emitterOk = Boolean(expectedEmitter && r.emitter === expectedEmitter);
      const rowOk = prevOk && hashOk && emitterOk;
      if (!rowOk) {
        chainOk = false;
        errors.push('Receipt #' + i + ' chain/hash mismatch');
      }
      leaves.push(recomputed);
      prev = recomputed;
      rows.push({
        index: i,
        pillar: r.pillar || 'UNKNOWN',
        emitter: r.emitter || '',
        timestamp: r.timestamp || '',
        actor: r.actor || '',
        action: r.action || '',
        verdict: r.verdict || '',
        receiptHash: r.receiptHash || '',
        chainOk: rowOk,
      });
    }

    const computedMerkle = leaves.length > 0 ? computeMerkleRoot(leaves) : null;
    const merkleOk = Boolean(chainOk && computedMerkle && bundle.merkleRoot && bundle.merkleRoot.toLowerCase() === computedMerkle);
    if (!merkleOk) errors.push('Merkle root mismatch');

    const core = stripField(stripField(bundle, 'signature'), 'bundleDigest');
    const computedDigest = sha256Hex(canonicalJson(core));
    const digestOk = Boolean(bundle.bundleDigest && bundle.bundleDigest.toLowerCase() === computedDigest);
    if (!digestOk) errors.push('Bundle digest mismatch');

    let sigStatus = 'UNSIGNED';
    let sigOk = true;
    const sig = bundle && bundle.signature;
    const pinnedPub = (pubKeyHex || '').trim();
    const effectivePub = (pinnedPub || (sig && sig.publicKeyHex) || '').trim();
    if (!sig && pinnedPub) {
      sigOk = false;
      sigStatus = 'UNSIGNED_REJECTED';
      errors.push('Pinned Ed25519 public key requires a signed bundle');
    } else if (sig) {
      if (!effectivePub || !/^[0-9a-fA-F]{64}$/.test(effectivePub)) {
        sigOk = false;
        sigStatus = 'MISSING_PUBKEY';
        errors.push('Ed25519 public key (64-char hex) required to verify signature');
      } else if (!sig.signatureHex || !/^[0-9a-fA-F]{128}$/.test(sig.signatureHex)) {
        sigOk = false;
        sigStatus = 'INVALID_SIG_FORMAT';
        errors.push('Invalid Ed25519 signatureHex');
      } else {
        const sigBytes = hexToBytes(sig.signatureHex);
        const pubBytes = hexToBytes(effectivePub);
        const msgBytes = new TextEncoder().encode(SPEC_VERSION + ':' + String(bundle.bundleDigest || ''));
        let verified = false;
        let engine = 'pure-js';
        if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
          try {
            const key = await globalThis.crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
            verified = await globalThis.crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, msgBytes);
            engine = 'webcrypto';
          } catch (_) {
            verified = verifyEd25519PureOffline(sigBytes, msgBytes, pubBytes);
            engine = 'pure-js';
          }
        } else {
          verified = verifyEd25519PureOffline(sigBytes, msgBytes, pubBytes);
          engine = 'pure-js';
        }
        sigOk = verified;
        sigStatus = verified ? 'VERIFIED (' + engine + ')' : 'FAILED (' + engine + ')';
        if (!verified) errors.push('Ed25519 signature verification failed');
      }
    }

    return {
      valid: chainOk && merkleOk && digestOk && sigOk && errors.length === 0,
      bundleId: bundle.bundleId || 'unknown',
      chainOk,
      merkleOk,
      digestOk,
      sigOk,
      sigStatus,
      computedMerkle,
      computedDigest,
      rows,
      errors,
    };
  }

  globalThis.__HA_VERIFY_OFFLINE__ = verifyBundleOffline;

  function el(id) { return typeof document !== 'undefined' ? document.getElementById(id) : null; }
  function setText(id, val) { const n = el(id); if (n) n.textContent = val; }

  async function renderVerification(bundle, pubKeyHex) {
    const res = await verifyBundleOffline(bundle, pubKeyHex);
    const banner = el('overall-banner');
    if (banner) {
      banner.className = res.valid ? 'banner pass' : 'banner fail';
      banner.textContent = res.valid
        ? 'VERIFIED — ZERO-EGRESS CRYPTOGRAPHIC PROOF INTACT'
        : 'TAMPER OR VERIFICATION FAILURE — ' + res.errors.join(' | ');
    }
    setText('meta-bundle-id', res.bundleId);
    setText('meta-chain', res.chainOk ? 'PASS (' + res.rows.length + ' receipts)' : 'FAIL');
    setText('meta-merkle', res.merkleOk ? 'PASS (' + String(res.computedMerkle || '').slice(0, 16) + '...)' : 'FAIL');
    setText('meta-digest', res.digestOk ? 'PASS (' + String(res.computedDigest || '').slice(0, 16) + '...)' : 'FAIL');
    setText('meta-sig', res.sigStatus);

    const tbody = el('receipt-tbody');
    if (tbody) {
      tbody.innerHTML = '';
      for (const row of res.rows) {
        const tr = document.createElement('tr');
        const cells = [
          String(row.index + 1),
          row.pillar + ' (' + row.emitter + ')',
          row.timestamp,
          row.actor,
          row.action,
          row.verdict,
          row.chainOk ? 'PASS' : 'FAIL',
          row.receiptHash.slice(0, 16) + '...',
        ];
        for (const text of cells) {
          const td = document.createElement('td');
          td.textContent = text;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
  }

  if (typeof document !== 'undefined') {
    let activeBundle = INITIAL_BUNDLE;
    const pubInput = el('pubkey-input');
    if (pubInput) pubInput.value = INITIAL_PUBKEY;

    const rerun = () => renderVerification(activeBundle, pubInput ? pubInput.value : INITIAL_PUBKEY);
    if (pubInput) pubInput.addEventListener('input', rerun);

    const dropZone = el('drop-zone');
    const fileInput = el('file-input');
    function handleJsonText(text) {
      try {
        activeBundle = JSON.parse(text);
        if (pubInput && !pubInput.value && activeBundle.signature && activeBundle.signature.publicKeyHex) {
          pubInput.value = activeBundle.signature.publicKeyHex;
        }
        rerun();
      } catch (err) {
        const banner = el('overall-banner');
        if (banner) {
          banner.className = 'banner fail';
          banner.textContent = 'INVALID JSON FILE — ' + err.message;
        }
      }
    }
    if (dropZone) {
      dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });
      dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
      dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => handleJsonText(String(reader.result || ''));
        reader.readAsText(file);
      });
    }
    if (fileInput) {
      fileInput.addEventListener('change', (e) => {
        const file = e.target && e.target.files && e.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => handleJsonText(String(reader.result || ''));
        reader.readAsText(file);
      });
    }
    rerun();
  }
})();`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${AIRGAPPED_CSP3}">
  <title>${title}</title>
  <style>
    :root { --bg: #0d1117; --card: #161b22; --border: #30363d; --fg: #e6edf3; --muted: #8b949e; --pass: #238636; --fail: #da3633; --accent: #58a6ff; }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 24px; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.5; }
    .wrap { max-width: 1120px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 20px; }
    .sub { color: var(--muted); font-size: 13px; margin-bottom: 16px; }
    .banner { padding: 14px 16px; border-radius: 8px; font-weight: 700; margin-bottom: 16px; border: 1px solid var(--border); }
    .banner.pass { background: rgba(35, 134, 54, 0.2); border-color: var(--pass); color: #7ee787; }
    .banner.fail { background: rgba(218, 54, 51, 0.2); border-color: var(--fail); color: #ff7b72; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
    .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .val { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 13px; margin-top: 4px; word-break: break-all; }
    .controls { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; align-items: center; }
    .controls input[type="text"] { flex: 1 1 420px; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--card); color: var(--fg); font-family: ui-monospace, monospace; font-size: 12px; }
    .drop { border: 2px dashed var(--border); border-radius: 8px; padding: 16px; text-align: center; color: var(--muted); margin-bottom: 16px; background: var(--card); }
    .drop.dragover { border-color: var(--accent); color: var(--fg); }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }
    th { background: #1f242c; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
    td:last-child { font-family: ui-monospace, monospace; font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>${title}</h1>
    <div class="sub">Air-Gapped Offline Verifier · CSP3 Zero-Egress (<code>connect-src 'none'</code>) · Pure-JS SHA-256 + RFC 8032 Ed25519</div>
    <div id="overall-banner" class="banner">Verifying bundle...</div>
    <div class="grid">
      <div class="card"><div class="label">Bundle ID</div><div id="meta-bundle-id" class="val">—</div></div>
      <div class="card"><div class="label">SHA-256 Chain</div><div id="meta-chain" class="val">—</div></div>
      <div class="card"><div class="label">Merkle Root</div><div id="meta-merkle" class="val">—</div></div>
      <div class="card"><div class="label">Bundle Digest</div><div id="meta-digest" class="val">—</div></div>
      <div class="card"><div class="label">Ed25519 Signature</div><div id="meta-sig" class="val">—</div></div>
    </div>
    <div class="controls">
      <label for="pubkey-input" class="label">Pinned Ed25519 Public Key (Hex):</label>
      <input id="pubkey-input" type="text" placeholder="64-character hex Ed25519 public key">
      <input id="file-input" type="file" accept=".json,application/json">
    </div>
    <div id="drop-zone" class="drop">Drop any <code>HA-EVIDENCE-v1</code> JSON bundle here for 100% offline re-verification</div>
    <table>
      <thead>
        <tr><th>#</th><th>Pillar</th><th>Timestamp</th><th>Actor</th><th>Action</th><th>Verdict</th><th>Chain</th><th>Receipt SHA-256</th></tr>
      </thead>
      <tbody id="receipt-tbody"></tbody>
    </table>
  </div>
  <script>${inlineScript}</script>
</body>
</html>
`;
}

export {
  ed25519VerifyPureJS,
  parsePublicKeyToRaw,
  generateKeypair,
  bytesToBase64,
  bytesToBase64Url,
  base64ToBytes,
  base64UrlToBytes,
};
