/**
 * Hypnotic Assembly LLC — Offline Signed Policy Pack Engine (`HA-POLICY-SIG-v1`)
 *
 * Provides tamper-evident, anti-rollback, zero-egress Ed25519 signed policy packs
 * for offline regulatory/security rule updates across all Hypnotic Assembly pillars.
 *
 * Reuses canonical JSON, SHA-256, Privacy Firewall, and WebCrypto + RFC 8032 Pure-JS
 * Ed25519 primitives from `./ha-evidence.mjs` (backed by `ed25519-license.mjs`).
 */

import {
  canonicalJson,
  sha256Hex,
  scanEvidencePrivacy,
  assertEvidencePrivacySafe,
  signEd25519Detached,
  verifyEd25519Detached,
  parsePublicKeyBytes,
  bytesToHex,
} from './ha-evidence.mjs';

export const POLICY_SPEC_VERSION = 'HA-POLICY-SIG-v1';

export const SUPPORTED_POLICY_CHANNELS = Object.freeze([
  'regpulse',
  'slopsquat',
  'owasp-mcp',
  'vciso-pack',
  'sec-regsp',
]);

const CHANNEL_SET = new Set(SUPPORTED_POLICY_CHANNELS);
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const TEXT_ENCODER = new TextEncoder();

function stripSignature(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k !== 'signature') out[k] = v;
  }
  return out;
}

function parseTimestampMs(value, fieldName) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a valid ISO-8601 timestamp string`);
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    throw new Error(`${fieldName} is not a valid ISO-8601 timestamp`);
  }
  return ms;
}

/**
 * Builds a canonical unsigned `HA-POLICY-SIG-v1` policy pack with deterministic `rulesSha256`.
 * Enforces strictly positive integer `seq`, valid channel, valid expiry window, and Privacy Firewall.
 */
export function createPolicyPack(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('createPolicyPack requires a plain object input');
  }

  assertEvidencePrivacySafe(input);

  const packId = typeof input.packId === 'string' ? input.packId.trim() : '';
  if (!packId) {
    throw new Error('Policy pack requires a non-empty "packId"');
  }

  const channel = typeof input.channel === 'string' ? input.channel.trim() : '';
  if (!CHANNEL_SET.has(channel)) {
    throw new Error(
      `Unsupported policy channel "${channel}". Allowed: ${SUPPORTED_POLICY_CHANNELS.join(', ')}`,
    );
  }

  const seq = input.seq;
  if (!Number.isInteger(seq) || seq < 1) {
    throw new Error('Policy pack "seq" must be a strictly positive integer (>= 1) for anti-rollback protection');
  }

  const issuedAt = input.issuedAt ?? new Date().toISOString();
  const issuedMs = parseTimestampMs(issuedAt, 'issuedAt');

  const expiresAt = input.expiresAt;
  const expiresMs = parseTimestampMs(expiresAt, 'expiresAt');
  if (expiresMs <= issuedMs) {
    throw new Error('Policy pack "expiresAt" must be strictly after "issuedAt"');
  }

  const publisher =
    typeof input.publisher === 'string' && input.publisher.trim().length > 0
      ? input.publisher.trim()
      : 'hypnotic-assembly';

  if (!Array.isArray(input.rules) || input.rules.length === 0) {
    throw new Error('Policy pack "rules" must be a non-empty deterministic JSON array');
  }

  const rulesSha256 = sha256Hex(canonicalJson(input.rules));
  if (input.rulesSha256 !== undefined) {
    if (
      typeof input.rulesSha256 !== 'string' ||
      input.rulesSha256.toLowerCase() !== rulesSha256
    ) {
      throw new Error('Provided rulesSha256 does not match canonical SHA-256 of rules');
    }
  }

  const pack = {
    specVersion: POLICY_SPEC_VERSION,
    packId,
    channel,
    seq,
    issuedAt,
    expiresAt,
    publisher,
    rules: input.rules,
    rulesSha256,
  };

  if (input.metadata !== undefined) {
    if (!input.metadata || typeof input.metadata !== 'object' || Array.isArray(input.metadata)) {
      throw new Error('Policy pack "metadata" must be a plain object');
    }
    pack.metadata = input.metadata;
  }

  assertEvidencePrivacySafe(pack);
  return pack;
}

/**
 * Signs an `HA-POLICY-SIG-v1` policy pack with Ed25519 over
 * `HA-POLICY-SIG-v1:<canonicalJson(unsignedPack)>`.
 */
export async function signPolicyPack(policyPack, privateKeyInput, options = {}) {
  const canonicalPack = createPolicyPack(stripSignature(policyPack));
  const signingPayload = TEXT_ENCODER.encode(`${POLICY_SPEC_VERSION}:${canonicalJson(canonicalPack)}`);
  const { signatureHex, signatureBase64Url } = await signEd25519Detached(
    signingPayload,
    privateKeyInput,
  );

  const signedAt = options.signedAt ?? new Date().toISOString();
  parseTimestampMs(signedAt, 'signedAt');

  const signature = {
    algorithm: 'Ed25519',
    domain: POLICY_SPEC_VERSION,
    signedAt,
    signatureHex,
    signatureBase64Url,
  };

  if (options.keyId) {
    signature.keyId = String(options.keyId).trim();
  }
  if (options.publicKey) {
    signature.publicKeyHex = bytesToHex(parsePublicKeyBytes(options.publicKey));
  }

  const signed = { ...canonicalPack, signature };
  assertEvidencePrivacySafe(signed);
  return signed;
}

/**
 * Verifies an offline signed `HA-POLICY-SIG-v1` policy pack:
 *   1. Privacy & Zero-Secret Firewall (zero forbidden keys / secret / email patterns)
 *   2. Schema & channel validation
 *   3. `rulesSha256` integrity against canonical JSON of `rules`
 *   4. Strictly monotonic anti-rollback enforcement (`seq >= minSeq`)
 *   5. Expiry & validity window enforcement (`issuedAt <= now < expiresAt`)
 *   6. Ed25519 signature verification (WebCrypto + RFC 8032 Pure-JS BigInt fallback)
 */
export async function verifyPolicyPack(signedPack, publicKeyHex, options = {}) {
  const {
    now = Date.now(),
    minSeq = 1,
    expectedChannel = null,
    clockSkewMs = 0,
    forcePureJS = false,
    allowFallback = true,
  } = options;

  const nowMs =
    typeof now === 'number'
      ? now
      : now instanceof Date
        ? now.getTime()
        : typeof now === 'string'
          ? Date.parse(now)
          : Number.NaN;

  const nowIso = Number.isNaN(nowMs) ? null : new Date(nowMs).toISOString();
  const errors = [];
  let primaryCode = null;
  let primaryReason = null;

  const recordError = (code, reason) => {
    if (!primaryCode) {
      primaryCode = code;
      primaryReason = reason;
    }
    errors.push(`${code}: ${reason}`);
  };

  if (!signedPack || typeof signedPack !== 'object' || Array.isArray(signedPack)) {
    return {
      valid: false,
      specVersion: POLICY_SPEC_VERSION,
      packId: null,
      channel: null,
      seq: null,
      engine: null,
      code: 'INVALID_FORMAT',
      reason: 'Signed policy pack must be a plain object',
      checks: {
        privacy: { ok: false, violations: [] },
        schema: { ok: false, reason: 'Signed policy pack must be a plain object' },
        rulesHash: { ok: false, expected: null, actual: null },
        antiRollback: { ok: false, seq: null, minSeq, reason: 'Invalid pack' },
        expiry: { ok: false, issuedAt: null, expiresAt: null, nowIso, reason: 'Invalid pack' },
        signature: { ok: false, engine: null, reason: 'Invalid pack' },
      },
      errors: ['INVALID_FORMAT: Signed policy pack must be a plain object'],
    };
  }

  // 1. Privacy & Zero-Secret Firewall
  const privacy = scanEvidencePrivacy(signedPack);
  if (!privacy.safe) {
    recordError(
      'PRIVACY_FIREWALL_VIOLATION',
      privacy.violations.map((v) => `[${v.code}] ${v.path}`).join('; '),
    );
  }

  // 2. Schema & channel validation
  let schemaOk = true;
  let schemaReason = null;
  if (signedPack.specVersion !== POLICY_SPEC_VERSION) {
    schemaOk = false;
    schemaReason = `Expected specVersion "${POLICY_SPEC_VERSION}", got "${String(signedPack.specVersion ?? '')}"`;
  } else if (typeof signedPack.packId !== 'string' || signedPack.packId.trim().length === 0) {
    schemaOk = false;
    schemaReason = 'Missing non-empty packId';
  } else if (!CHANNEL_SET.has(signedPack.channel)) {
    schemaOk = false;
    schemaReason = `Unsupported channel "${String(signedPack.channel ?? '')}"`;
  } else if (expectedChannel && signedPack.channel !== expectedChannel) {
    schemaOk = false;
    schemaReason = `Channel "${signedPack.channel}" does not match expected "${expectedChannel}"`;
  } else if (typeof signedPack.publisher !== 'string' || signedPack.publisher.trim().length === 0) {
    schemaOk = false;
    schemaReason = 'Missing non-empty publisher';
  } else if (!Array.isArray(signedPack.rules) || signedPack.rules.length === 0) {
    schemaOk = false;
    schemaReason = 'Policy pack rules must be a non-empty array';
  }
  if (!schemaOk) {
    recordError('INVALID_SCHEMA', schemaReason);
  }

  // 3. rulesSha256 integrity
  let computedRulesSha = null;
  let rulesHashOk = false;
  if (Array.isArray(signedPack.rules)) {
    try {
      computedRulesSha = sha256Hex(canonicalJson(signedPack.rules));
      rulesHashOk =
        typeof signedPack.rulesSha256 === 'string' &&
        HEX_64_RE.test(signedPack.rulesSha256) &&
        signedPack.rulesSha256.toLowerCase() === computedRulesSha;
    } catch (err) {
      recordError('RULES_CANONICAL_ERROR', err.message);
    }
  }
  if (!rulesHashOk) {
    recordError(
      'RULES_DIGEST_MISMATCH',
      'Computed SHA-256 of rules does not match policy pack rulesSha256',
    );
  }

  // 4. Anti-rollback monotonic sequence check
  const effectiveMinSeq = Number.isInteger(minSeq) && minSeq >= 1 ? minSeq : 1;
  let antiRollbackOk = false;
  let antiRollbackReason = null;
  if (!Number.isInteger(signedPack.seq) || signedPack.seq < 1) {
    antiRollbackReason = 'Policy pack seq must be a positive integer (>= 1)';
    recordError('INVALID_SEQ', antiRollbackReason);
  } else if (signedPack.seq < effectiveMinSeq) {
    antiRollbackReason = `Anti-rollback rejected policy pack seq=${signedPack.seq} < minSeq=${effectiveMinSeq}`;
    recordError('ROLLBACK_DETECTED', antiRollbackReason);
  } else {
    antiRollbackOk = true;
  }

  // 5. Expiry & validity window check
  let expiryOk = false;
  let expiryReason = null;
  const issuedMs = typeof signedPack.issuedAt === 'string' ? Date.parse(signedPack.issuedAt) : Number.NaN;
  const expiresMs = typeof signedPack.expiresAt === 'string' ? Date.parse(signedPack.expiresAt) : Number.NaN;
  if (Number.isNaN(nowMs)) {
    expiryReason = 'Invalid verification "now" timestamp';
    recordError('INVALID_TIME', expiryReason);
  } else if (Number.isNaN(issuedMs) || Number.isNaN(expiresMs)) {
    expiryReason = 'Policy pack issuedAt and expiresAt must be valid ISO-8601 timestamps';
    recordError('INVALID_TIMESTAMPS', expiryReason);
  } else if (expiresMs <= issuedMs) {
    expiryReason = 'Policy pack expiresAt must be strictly greater than issuedAt';
    recordError('INVALID_TIMESTAMPS', expiryReason);
  } else if (nowMs >= expiresMs + clockSkewMs) {
    expiryReason = `Policy pack expired at ${signedPack.expiresAt}`;
    recordError('EXPIRED', expiryReason);
  } else if (nowMs < issuedMs - clockSkewMs) {
    expiryReason = `Policy pack not valid before ${signedPack.issuedAt}`;
    recordError('NOT_YET_VALID', expiryReason);
  } else {
    expiryOk = true;
  }

  // 6. Ed25519 cryptographic signature check
  let sigOk = false;
  let sigEngine = null;
  let sigReason = null;

  if (!publicKeyHex) {
    sigReason = 'Pinned Ed25519 public key is required to verify policy packs';
    recordError('PUBLIC_KEY_REQUIRED', sigReason);
  } else if (!signedPack.signature || typeof signedPack.signature !== 'object') {
    sigReason = 'Missing signature object on policy pack';
    recordError('SIGNATURE_MISSING', sigReason);
  } else if (signedPack.signature.algorithm !== 'Ed25519') {
    sigReason = `Unsupported signature algorithm "${String(signedPack.signature.algorithm ?? '')}"`;
    recordError('INVALID_SIGNATURE', sigReason);
  } else {
    let pinnedHex = null;
    try {
      pinnedHex = bytesToHex(parsePublicKeyBytes(publicKeyHex));
    } catch (err) {
      sigReason = `Invalid public key: ${err.message}`;
      recordError('INVALID_PUBLIC_KEY', sigReason);
    }

    if (
      pinnedHex &&
      signedPack.signature.publicKeyHex &&
      signedPack.signature.publicKeyHex.toLowerCase() !== pinnedHex
    ) {
      sigReason = 'Pinned public key does not match policy pack signature.publicKeyHex';
      recordError('PUBLIC_KEY_MISMATCH', sigReason);
    } else if (pinnedHex) {
      const sigValue = signedPack.signature.signatureHex || signedPack.signature.signatureBase64Url;
      const unsignedPack = stripSignature(signedPack);
      const signingPayload = TEXT_ENCODER.encode(
        `${POLICY_SPEC_VERSION}:${canonicalJson(unsignedPack)}`,
      );
      const verifyRes = await verifyEd25519Detached(sigValue, signingPayload, publicKeyHex, {
        forcePureJS,
        allowFallback,
      });
      sigOk = verifyRes.valid;
      sigEngine = verifyRes.engine;
      sigReason = verifyRes.reason;
      if (!verifyRes.valid) {
        recordError('INVALID_SIGNATURE', verifyRes.reason || 'Ed25519 signature verification failed');
      }
    }
  }

  const valid =
    errors.length === 0 &&
    privacy.safe &&
    schemaOk &&
    rulesHashOk &&
    antiRollbackOk &&
    expiryOk &&
    sigOk;

  return {
    valid,
    specVersion: POLICY_SPEC_VERSION,
    packId: typeof signedPack.packId === 'string' ? signedPack.packId : null,
    channel: typeof signedPack.channel === 'string' ? signedPack.channel : null,
    seq: Number.isInteger(signedPack.seq) ? signedPack.seq : null,
    engine: sigEngine,
    code: valid ? 'OK' : primaryCode || 'VERIFICATION_FAILED',
    reason: valid ? null : primaryReason,
    checks: {
      privacy: { ok: privacy.safe, violations: privacy.violations },
      schema: { ok: schemaOk, reason: schemaReason },
      rulesHash: { ok: rulesHashOk, expected: computedRulesSha, actual: signedPack.rulesSha256 ?? null },
      antiRollback: { ok: antiRollbackOk, seq: signedPack.seq ?? null, minSeq: effectiveMinSeq, reason: antiRollbackReason },
      expiry: {
        ok: expiryOk,
        issuedAt: signedPack.issuedAt ?? null,
        expiresAt: signedPack.expiresAt ?? null,
        nowIso,
        reason: expiryReason,
      },
      signature: { ok: sigOk, engine: sigEngine, reason: sigReason },
    },
    errors,
  };
}
