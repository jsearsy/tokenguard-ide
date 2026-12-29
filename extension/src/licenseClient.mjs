import { createHash } from 'node:crypto';
import os from 'node:os';
import {
  ALLOWED_PRO_SKUS,
  isOfflineHa1License,
  verifyOfflineProLicense,
  verifyOfflineProLicenseSync,
} from './offlineLicense.mjs';

export {
  ALLOWED_PRO_SKUS,
  isOfflineHa1License,
  verifyOfflineProLicense,
  verifyOfflineProLicenseSync,
};

const LICENSE_PREFIX_REGEX = /^TG-(TEAM|ORG)-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/;

export const TIER_FEATURES = {
  free: {
    seatCap: 1,
    localFirewall: true,
    localProxy: true,
    commitTrailers: true,
    soc2Export: false,
    teamRollup: false,
  },
  team: {
    seatCap: 10,
    priceMonthlyUsd: 49,
    localFirewall: true,
    localProxy: true,
    commitTrailers: true,
    soc2Export: true,
    teamRollup: true,
  },
  org: {
    seatCap: 40,
    priceMonthlyUsd: 149,
    localFirewall: true,
    localProxy: true,
    commitTrailers: true,
    soc2Export: true,
    teamRollup: true,
  },
};

function decodeBase64UrlJson(b64url) {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const jsonStr = Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
  return JSON.parse(jsonStr);
}

/**
 * Generate a privacy-safe anonymous device fingerprint for seat cap enforcement.
 */
export function getAnonymousMachineId() {
  const raw = `${os.hostname()}|${os.platform()}|${os.arch()}|${os.userInfo().username}`;
  return createHash('sha256').update(raw).digest('hex').slice(0, 24);
}

/**
 * Parse a TokenGuard license key locally (structural check + expiry check).
 * Full cryptographic verification occurs on the Cloudflare Worker or when signing secret is known.
 */
export function parseLicenseKey(licenseKey) {
  if (!licenseKey || typeof licenseKey !== 'string') {
    return { validStructure: false, reason: 'Empty license key' };
  }
  const trimmed = licenseKey.trim();
  const match = trimmed.match(LICENSE_PREFIX_REGEX);
  if (!match) {
    return { validStructure: false, reason: 'Malformed license key format (expected TG-TEAM-... or TG-ORG-...)' };
  }

  const [, prefixTier, payloadB64, signatureB64] = match;
  try {
    const payload = decodeBase64UrlJson(payloadB64);
    const tier = String(payload.tier || prefixTier.toLowerCase()).toLowerCase();
    const expired = payload.exp ? Date.now() > Number(payload.exp) * 1000 : false;
    return {
      validStructure: true,
      expired,
      tier,
      orgId: payload.orgId,
      seatCap: Number(payload.seatCap || TIER_FEATURES[tier]?.seatCap || 10),
      expiresAt: payload.exp ? new Date(Number(payload.exp) * 1000).toISOString() : null,
      payload,
      signature: signatureB64,
    };
  } catch {
    return { validStructure: false, reason: 'Unable to decode license payload' };
  }
}

export const DEFAULT_LICENSE_SERVER_URL = '';

/**
 * Verify a team/org license key against the TokenGuard Cloudflare Worker backend.
 */
export async function verifyLicenseOnline({
  licenseKey,
  serverUrl = DEFAULT_LICENSE_SERVER_URL,
  machineId = getAnonymousMachineId(),
  fetchImpl = globalThis.fetch,
}) {
  const parsed = parseLicenseKey(licenseKey);
  if (!parsed.validStructure) {
    return { valid: false, tier: 'free', reason: parsed.reason };
  }

  const base = String(serverUrl || '').trim().replace(/\/+$/, '');
  if (!base) {
    return {
      valid: false,
      tier: 'free',
      reason: 'No online license server configured. Use an offline HA1.* Ed25519 license key or configure tokenguard.license.serverUrl.',
    };
  }
  const response = await fetchImpl(`${base}/v1/license/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ licenseKey: licenseKey.trim(), machineId }),
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.valid) {
    return {
      valid: false,
      tier: 'free',
      reason: data.error || data.reason || `Verification failed (HTTP ${response.status})`,
    };
  }

  return {
    valid: true,
    tier: data.tier,
    orgId: data.orgId,
    seatCap: data.seatCap,
    seatsUsed: data.seatsUsed,
    expiresAt: data.expiresAt,
    refreshedLicenseKey: data.refreshedLicenseKey || null,
    features: TIER_FEATURES[data.tier] || TIER_FEATURES.team,
  };
}

/**
 * Submit a privacy-safe aggregated audit rollup to the TokenGuard Team Worker.
 */
export async function uploadAuditRollup({
  licenseKey,
  rollupPayload,
  serverUrl = DEFAULT_LICENSE_SERVER_URL,
  fetchImpl = globalThis.fetch,
}) {
  const base = serverUrl.replace(/\/+$/, '');
  const response = await fetchImpl(`${base}/v1/audit/rollup`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${licenseKey.trim()}`,
    },
    body: JSON.stringify(rollupPayload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `Rollup upload failed (HTTP ${response.status})`);
  }
  return data;
}
