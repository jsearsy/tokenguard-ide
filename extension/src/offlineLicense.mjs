/**
 * TokenGuard IDE — Offline Ed25519 Paddle Pro License Verifier (`HA1.*`)
 *
 * Strictly zero-egress, zero network calls, zero Cloudflare KV phone-home,
 * and Paddle Pro offline Ed25519 verification only.
 * Reuses Hypnotic Assembly's canonical offline Ed25519 license engine.
 */

import {
  verifyLicense,
  verifyLicensePureJS,
  signLicense,
  generateKeypair,
  TOKEN_VERSION,
  CANONICAL_ISSUER,
} from './vendor/ed25519-license.mjs';

export const ALLOWED_PRO_SKUS = Object.freeze([
  'tokenguard-pro',
  'rulefile-gate-team',
]);

export const FREE_ENTITLEMENTS = Object.freeze({
  preToolUseGate: true,
  mcpLockGuard: true,
  secretEgressGuard: true,
  rulefileGuard: true,
  copyleftPreInstallGuard: true,
  signedPolicyPacks: false,
  haEvidenceBundles: false,
  orgAllowlists: false,
  offlineVerified: false,
});

export const PRO_ENTITLEMENTS = Object.freeze({
  preToolUseGate: true,
  mcpLockGuard: true,
  secretEgressGuard: true,
  rulefileGuard: true,
  copyleftPreInstallGuard: true,
  signedPolicyPacks: true,
  haEvidenceBundles: true,
  orgAllowlists: true,
  offlineVerified: true,
});

function buildResult(verification, allowedSkus) {
  if (!verification.valid) {
    return {
      valid: false,
      offline: true,
      tier: 'free',
      sku: null,
      seats: 1,
      sub: null,
      expiresAt: null,
      engine: verification.engine ?? null,
      code: verification.code ?? 'INVALID_LICENSE',
      reason: verification.reason ?? 'Offline Ed25519 license verification failed',
      features: { ...FREE_ENTITLEMENTS },
      payload: null,
    };
  }

  const payload = verification.payload;
  const skuSet = new Set(allowedSkus);
  if (skuSet.size > 0 && !skuSet.has(payload.sku)) {
    return {
      valid: false,
      offline: true,
      tier: 'free',
      sku: payload.sku,
      seats: 1,
      sub: payload.sub,
      expiresAt: new Date(payload.exp * 1000).toISOString(),
      engine: verification.engine ?? null,
      code: 'SKU_MISMATCH',
      reason: `License SKU "${payload.sku}" is not authorized for TokenGuard Pro (expected: ${[...skuSet].join(', ')})`,
      features: { ...FREE_ENTITLEMENTS },
      payload: null,
    };
  }

  const normalizedTier = String(payload.tier || 'pro').toLowerCase();
  const tier = normalizedTier === 'team' || normalizedTier === 'org' ? normalizedTier : 'pro';

  return {
    valid: true,
    offline: true,
    tokenVersion: verification.tokenVersion ?? TOKEN_VERSION,
    issuer: payload.iss ?? CANONICAL_ISSUER,
    tier,
    sku: payload.sku,
    seats: payload.seats,
    sub: payload.sub,
    org: payload.org ?? null,
    orderId: payload.orderId ?? null,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    engine: verification.engine,
    code: 'OK',
    reason: null,
    features: {
      ...PRO_ENTITLEMENTS,
      declaredFeatures: [...(payload.features || [])],
    },
    payload,
  };
}

/**
 * Checks if a string looks like an `HA1.<payload>.<sig>` offline Ed25519 license token.
 */
export function isOfflineHa1License(token) {
  if (typeof token !== 'string') return false;
  const parts = token.trim().split('.');
  return parts.length === 3 && parts[0] === TOKEN_VERSION && parts[1].length > 0 && parts[2].length > 0;
}

/**
 * Verifies an offline `HA1.*` Paddle Pro Ed25519 license token (async, WebCrypto primary + Pure-JS fallback).
 * Strictly zero network egress.
 */
export async function verifyOfflineProLicense(token, publicKeyInput, options = {}) {
  const {
    allowedSkus = ALLOWED_PRO_SKUS,
    nowMs,
    clockSkewSec = 0,
    forcePureJS = false,
    allowFallback = true,
  } = options;

  if (!token || typeof token !== 'string' || !token.trim()) {
    return buildResult(
      { valid: false, engine: null, code: 'MISSING_TOKEN', reason: 'License token is empty' },
      allowedSkus,
    );
  }
  if (!publicKeyInput) {
    return buildResult(
      { valid: false, engine: null, code: 'MISSING_PUBLIC_KEY', reason: 'Ed25519 public key is required for offline verification' },
      allowedSkus,
    );
  }

  const verification = await verifyLicense(token.trim(), publicKeyInput, {
    nowMs,
    clockSkewSec,
    forcePureJS,
    allowFallback,
  });

  return buildResult(verification, allowedSkus);
}

/**
 * Synchronous pure-JS BigInt RFC 8032 Ed25519 verifier for air-gapped sync call sites.
 */
export function verifyOfflineProLicenseSync(token, publicKeyInput, options = {}) {
  const { allowedSkus = ALLOWED_PRO_SKUS, nowMs, clockSkewSec = 0 } = options;

  if (!token || typeof token !== 'string' || !token.trim()) {
    return buildResult(
      { valid: false, engine: 'pure-js', code: 'MISSING_TOKEN', reason: 'License token is empty' },
      allowedSkus,
    );
  }
  if (!publicKeyInput) {
    return buildResult(
      { valid: false, engine: 'pure-js', code: 'MISSING_PUBLIC_KEY', reason: 'Ed25519 public key is required for offline verification' },
      allowedSkus,
    );
  }

  const verification = verifyLicensePureJS(token.trim(), publicKeyInput, {
    nowMs,
    clockSkewSec,
  });

  return buildResult(verification, allowedSkus);
}

export { signLicense, generateKeypair, TOKEN_VERSION, CANONICAL_ISSUER };
