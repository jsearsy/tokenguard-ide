/**
 * Web Crypto (Cloudflare Worker + Node 22 compatible) HMAC-SHA256 utilities
 * for Stripe webhook verification and offline-verifiable TokenGuard license keys.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(b64url) {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex) {
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function timingSafeEqualBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function importHmacKey(secret) {
  return globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

export async function hmacSha256Bytes(secret, message) {
  const key = await importHmacKey(secret);
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return new Uint8Array(sig);
}

/**
 * Compute a valid Stripe-Signature header (`t=<ts>,v1=<hmac_hex>`) for a raw payload.
 */
export async function signStripeWebhookPayload(rawBody, webhookSecret, timestampSec = Math.floor(Date.now() / 1000)) {
  const signedPayload = `${timestampSec}.${rawBody}`;
  const sigBytes = await hmacSha256Bytes(webhookSecret, signedPayload);
  return `t=${timestampSec},v1=${bytesToHex(sigBytes)}`;
}

/**
 * Verify Stripe `Stripe-Signature` header using HMAC-SHA256 with replay tolerance.
 */
export async function verifyStripeSignature(rawBody, headerValue, webhookSecret, toleranceSec = 300) {
  if (!headerValue || !webhookSecret) {
    return { valid: false, reason: 'Missing Stripe-Signature header or webhook secret' };
  }

  let timestamp = null;
  const v1Signatures = [];
  for (const part of headerValue.split(',')) {
    const [k, v] = part.trim().split('=');
    if (k === 't') timestamp = Number(v);
    if (k === 'v1' && v) v1Signatures.push(v);
  }

  if (!Number.isFinite(timestamp) || v1Signatures.length === 0) {
    return { valid: false, reason: 'Malformed Stripe-Signature header' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'Stripe webhook timestamp outside replay tolerance window' };
  }

  const expectedBytes = await hmacSha256Bytes(webhookSecret, `${timestamp}.${rawBody}`);
  for (const candidateHex of v1Signatures) {
    const candidateBytes = hexToBytes(candidateHex);
    if (candidateBytes && timingSafeEqualBytes(expectedBytes, candidateBytes)) {
      return { valid: true, timestamp };
    }
  }

  return { valid: false, reason: 'Invalid Stripe-Signature HMAC digest' };
}

/**
 * Mint an HMAC-SHA256 signed offline-verifiable TokenGuard license key.
 * Format: TG-<TIER>-<payloadB64Url>.<sigB64Url>
 */
export async function mintLicenseKey(claims, signingSecret) {
  const tier = String(claims.tier || 'team').toLowerCase();
  const prefix = tier === 'org' ? 'TG-ORG' : 'TG-TEAM';
  const payloadObj = {
    v: 1,
    id: claims.id,
    orgId: claims.orgId,
    tier,
    seatCap: Number(claims.seatCap || (tier === 'org' ? 40 : 10)),
    iat: Number(claims.iat || Math.floor(Date.now() / 1000)),
    exp: Number(claims.exp),
    subId: claims.subId || null,
  };

  const payloadB64 = bytesToBase64Url(encoder.encode(JSON.stringify(payloadObj)));
  const signingInput = `${prefix}-${payloadB64}`;
  const sigBytes = await hmacSha256Bytes(signingSecret, signingInput);
  const sigB64 = bytesToBase64Url(sigBytes);

  return {
    licenseKey: `${signingInput}.${sigB64}`,
    claims: payloadObj,
  };
}

/**
 * Cryptographically verify an HMAC-signed TokenGuard license key.
 * When `options.ignoreExpiration` is true, signature validity is enforced while
 * expiration is left to the caller (e.g. authoritative KV state after renewal).
 */
export async function verifyLicenseKeySignature(
  licenseKey,
  signingSecret,
  nowMs = Date.now(),
  options = {}
) {
  if (!licenseKey || typeof licenseKey !== 'string') {
    return { valid: false, reason: 'Missing license key' };
  }
  const trimmed = licenseKey.trim();
  const match = trimmed.match(/^(TG-(?:TEAM|ORG))-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/);
  if (!match) {
    return { valid: false, reason: 'Malformed license key format' };
  }

  const [, prefix, payloadB64, sigB64] = match;
  const signingInput = `${prefix}-${payloadB64}`;
  const expectedSig = await hmacSha256Bytes(signingSecret, signingInput);
  let providedSig;
  try {
    providedSig = base64UrlToBytes(sigB64);
  } catch {
    return { valid: false, reason: 'Invalid signature encoding' };
  }

  if (!timingSafeEqualBytes(expectedSig, providedSig)) {
    return { valid: false, reason: 'Invalid license signature' };
  }

  let claims;
  try {
    claims = JSON.parse(decoder.decode(base64UrlToBytes(payloadB64)));
  } catch {
    return { valid: false, reason: 'Corrupt license payload' };
  }

  const expired = !claims.exp || nowMs > Number(claims.exp) * 1000;
  if (expired && !options.ignoreExpiration) {
    return { valid: false, reason: 'License key has expired', claims };
  }

  return { valid: true, claims, tokenExpired: expired };
}
