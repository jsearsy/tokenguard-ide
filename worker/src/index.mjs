import {
  mintLicenseKey,
  verifyLicenseKeySignature,
  verifyStripeSignature,
} from './crypto.mjs';
import { validateAuditRollupPayload } from './privacyGuard.mjs';

export const PLANS = {
  team: { tier: 'team', seatCap: 10, priceMonthlyUsd: 59, amountCents: 5900 },
  org: { tier: 'org', seatCap: 40, priceMonthlyUsd: 149, amountCents: 14900 },
};

/**
 * In-memory Cloudflare KV-compatible store for local Node execution and unit tests.
 */
export function createMemoryKv() {
  const store = new Map();
  return {
    async get(key, options) {
      if (!store.has(key)) return null;
      const val = store.get(key);
      if (options === 'json' || options?.type === 'json') {
        return JSON.parse(val);
      }
      return val;
    },
    async put(key, value) {
      store.set(key, typeof value === 'string' ? value : JSON.stringify(value));
    },
    async delete(key) {
      store.delete(key);
    },
    _dump() {
      return new Map(store);
    },
  };
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-allow-headers': 'content-type, authorization, stripe-signature, x-tokenguard-license',
      ...extraHeaders,
    },
  });
}

function resolvePlanFromStripeObject(obj, env) {
  const metaTier = String(obj?.metadata?.tier || '').toLowerCase();
  if (metaTier === 'org') return PLANS.org;
  if (metaTier === 'team') return PLANS.team;

  const priceId =
    obj?.metadata?.price_id ||
    obj?.lines?.data?.[0]?.price?.id ||
    obj?.items?.data?.[0]?.price?.id ||
    '';

  if (env.STRIPE_PRICE_ORG && priceId === env.STRIPE_PRICE_ORG) return PLANS.org;
  if (env.STRIPE_PRICE_TEAM && priceId === env.STRIPE_PRICE_TEAM) return PLANS.team;

  const amount = Number(obj?.amount_total ?? obj?.amount_paid ?? obj?.plan?.amount ?? 5900);
  if (amount >= PLANS.org.amountCents) return PLANS.org;
  return PLANS.team;
}

function generateId(prefix) {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return `${prefix}_${hex}`;
}

async function handleStripeWebhook(request, env) {
  const rawBody = await request.text();
  const sigHeader = request.headers.get('stripe-signature') || '';
  const verification = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);

  if (!verification.valid) {
    return jsonResponse({ error: verification.reason }, 401);
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: 'Invalid Stripe event JSON' }, 400);
  }

  const eventType = event.type;
  const dataObj = event.data?.object || {};

  if (eventType === 'checkout.session.completed' || eventType === 'invoice.paid') {
    const plan = resolvePlanFromStripeObject(dataObj, env);
    const subId = String(dataObj.subscription || dataObj.id || generateId('sub'));
    const orgId = String(
      dataObj.metadata?.org_id ||
        dataObj.customer ||
        dataObj.customer_email ||
        generateId('org')
    );

    const nowSec = Math.floor(Date.now() / 1000);
    const periodEnd = Number(
      dataObj.lines?.data?.[0]?.period?.end ||
        dataObj.current_period_end ||
        nowSec + 35 * 24 * 3600
    );

    // Reuse existing license ID if renewing the same subscription
    const existingLicenseId = env.LICENSES_KV ? await env.LICENSES_KV.get(`sub:${subId}`) : null;
    const licenseId = existingLicenseId || generateId('lic');

    const { licenseKey, claims } = await mintLicenseKey(
      {
        id: licenseId,
        orgId,
        tier: plan.tier,
        seatCap: plan.seatCap,
        iat: nowSec,
        exp: periodEnd,
        subId,
      },
      env.LICENSE_SIGNING_SECRET
    );

    let seats = [];
    if (existingLicenseId && env.LICENSES_KV) {
      const prev = await env.LICENSES_KV.get(`license:${existingLicenseId}`, 'json');
      if (prev && Array.isArray(prev.seats)) seats = prev.seats;
    }

    const record = {
      licenseId,
      orgId,
      tier: plan.tier,
      seatCap: plan.seatCap,
      subId,
      revoked: false,
      seats,
      issuedAt: new Date(claims.iat * 1000).toISOString(),
      expiresAt: new Date(claims.exp * 1000).toISOString(),
    };

    if (env.LICENSES_KV) {
      await env.LICENSES_KV.put(`license:${licenseId}`, JSON.stringify(record));
      await env.LICENSES_KV.put(`sub:${subId}`, licenseId);
      if (eventType === 'checkout.session.completed' && dataObj.id) {
        await env.LICENSES_KV.put(
          `session:${String(dataObj.id)}`,
          JSON.stringify({
            licenseId,
            licenseKey,
            tier: plan.tier,
            seatCap: plan.seatCap,
            expiresAt: record.expiresAt,
          })
        );
      }
    }

    return jsonResponse({
      received: true,
      eventType,
      provisioned: {
        licenseId,
        licenseKey,
        orgId,
        tier: plan.tier,
        seatCap: plan.seatCap,
        expiresAt: record.expiresAt,
      },
    });
  }

  if (eventType === 'customer.subscription.deleted') {
    const subId = String(dataObj.id || dataObj.subscription || '');
    const licenseId = env.LICENSES_KV && subId ? await env.LICENSES_KV.get(`sub:${subId}`) : null;
    if (licenseId && env.LICENSES_KV) {
      const existing = await env.LICENSES_KV.get(`license:${licenseId}`, 'json');
      if (existing) {
        existing.revoked = true;
        existing.revokedAt = new Date().toISOString();
        await env.LICENSES_KV.put(`license:${licenseId}`, JSON.stringify(existing));
      }
    }
    return jsonResponse({
      received: true,
      eventType,
      revoked: Boolean(licenseId),
      licenseId: licenseId || null,
    });
  }

  return jsonResponse({ received: true, ignored: true, eventType });
}

async function handleLicenseVerify(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ valid: false, error: 'Invalid JSON body' }, 400);
  }

  const licenseKey = String(body.licenseKey || '').trim();
  const machineId = body.machineId ? String(body.machineId).slice(0, 64) : null;

  const sigResult = await verifyLicenseKeySignature(licenseKey, env.LICENSE_SIGNING_SECRET, Date.now(), {
    ignoreExpiration: true,
  });
  if (!sigResult.valid) {
    return jsonResponse({ valid: false, error: sigResult.reason }, 401);
  }

  const { claims } = sigResult;
  let record = null;
  if (env.LICENSES_KV) {
    record = await env.LICENSES_KV.get(`license:${claims.id}`, 'json');
  }

  if (record?.revoked) {
    return jsonResponse({ valid: false, error: 'License has been revoked' }, 403);
  }

  const nowMs = Date.now();
  const effectiveExpMs = record?.expiresAt ? Date.parse(record.expiresAt) : Number(claims.exp || 0) * 1000;
  if (!Number.isFinite(effectiveExpMs) || nowMs > effectiveExpMs) {
    return jsonResponse({ valid: false, error: 'License key has expired' }, 401);
  }

  const effectiveTier = record?.tier || claims.tier;
  const seatCap = Number(record?.seatCap ?? claims.seatCap);
  const seats = Array.isArray(record?.seats) ? [...record.seats] : [];

  if (machineId) {
    if (!seats.includes(machineId)) {
      if (seats.length >= seatCap) {
        return jsonResponse(
          {
            valid: false,
            error: `Seat cap exceeded (${seats.length}/${seatCap} active seats)`,
            tier: effectiveTier,
            seatCap,
            seatsUsed: seats.length,
          },
          403
        );
      }
      seats.push(machineId);
      if (env.LICENSES_KV) {
        const updated = {
          ...(record || {
            licenseId: claims.id,
            orgId: claims.orgId,
            tier: effectiveTier,
            seatCap,
            subId: claims.subId,
            revoked: false,
            issuedAt: new Date(claims.iat * 1000).toISOString(),
            expiresAt: new Date(effectiveExpMs).toISOString(),
          }),
          seats,
        };
        await env.LICENSES_KV.put(`license:${claims.id}`, JSON.stringify(updated));
      }
    }
  }

  let refreshedLicenseKey = null;
  if (sigResult.tokenExpired && record?.expiresAt) {
    const minted = await mintLicenseKey(
      {
        id: claims.id,
        orgId: record.orgId || claims.orgId,
        tier: effectiveTier,
        seatCap,
        iat: Math.floor(nowMs / 1000),
        exp: Math.floor(effectiveExpMs / 1000),
        subId: record.subId || claims.subId,
      },
      env.LICENSE_SIGNING_SECRET
    );
    refreshedLicenseKey = minted.licenseKey;
  }

  return jsonResponse({
    valid: true,
    licenseId: claims.id,
    orgId: record?.orgId || claims.orgId,
    tier: effectiveTier,
    seatCap,
    seatsUsed: seats.length,
    expiresAt: new Date(effectiveExpMs).toISOString(),
    ...(refreshedLicenseKey ? { refreshedLicenseKey } : {}),
  });
}

async function handleAuditRollup(request, env) {
  const authHeader = request.headers.get('authorization') || '';
  const bearerKey = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const licenseKey = bearerKey || (request.headers.get('x-tokenguard-license') || '').trim();

  const sigResult = await verifyLicenseKeySignature(licenseKey, env.LICENSE_SIGNING_SECRET, Date.now(), {
    ignoreExpiration: true,
  });
  if (!sigResult.valid) {
    return jsonResponse({ accepted: false, error: sigResult.reason || 'Valid Team/Org license required' }, 401);
  }

  const { claims } = sigResult;
  let record = null;
  if (env.LICENSES_KV) {
    record = await env.LICENSES_KV.get(`license:${claims.id}`, 'json');
    if (record?.revoked) {
      return jsonResponse({ accepted: false, error: 'License has been revoked' }, 403);
    }
  }

  const effectiveExpMs = record?.expiresAt ? Date.parse(record.expiresAt) : Number(claims.exp || 0) * 1000;
  if (!Number.isFinite(effectiveExpMs) || Date.now() > effectiveExpMs) {
    return jsonResponse({ accepted: false, error: 'License key has expired' }, 401);
  }

  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ accepted: false, error: 'Invalid JSON payload' }, 400);
  }

  const privacyCheck = validateAuditRollupPayload(payload);
  if (!privacyCheck.ok) {
    return jsonResponse(
      {
        accepted: false,
        error: `Privacy guard rejected audit rollup: ${privacyCheck.reason}`,
      },
      422
    );
  }

  const orgId = claims.orgId;
  const period = String(payload.period);
  const repoHash = String(payload.repoHash);
  const rollupId = generateId('rollup');
  const receivedAt = new Date().toISOString();

  const storedEntry = {
    rollupId,
    orgId,
    period,
    repoHash,
    receivedAt,
    metrics: payload.metrics,
    modelsUsed: payload.modelsUsed || [],
    redactionBreakdown: payload.redactionBreakdown || {},
    reportIntegritySha256: payload.reportIntegritySha256 || null,
  };

  let teamTotals = {
    requestCount: payload.metrics.requestCount,
    totalInputTokens: payload.metrics.totalInputTokens,
    totalCachedInputTokens: payload.metrics.totalCachedInputTokens,
    totalOutputTokens: payload.metrics.totalOutputTokens,
    totalCostUsd: Number(payload.metrics.totalCostUsd.toFixed(6)),
    totalCacheSavingsUsd: Number((payload.metrics.totalCacheSavingsUsd || 0).toFixed(6)),
    totalSecretsRedacted: payload.metrics.totalSecretsRedacted || 0,
    totalRequestsBlocked: payload.metrics.totalRequestsBlocked || 0,
    rollupCount: 1,
  };

  if (env.AUDIT_KV) {
    await env.AUDIT_KV.put(`rollup:${orgId}:${period}:${rollupId}`, JSON.stringify(storedEntry));
    const totalsKey = `org-totals:${orgId}:${period}`;
    const existing = await env.AUDIT_KV.get(totalsKey, 'json');
    if (existing) {
      teamTotals = {
        requestCount: existing.requestCount + payload.metrics.requestCount,
        totalInputTokens: existing.totalInputTokens + payload.metrics.totalInputTokens,
        totalCachedInputTokens: existing.totalCachedInputTokens + payload.metrics.totalCachedInputTokens,
        totalOutputTokens: existing.totalOutputTokens + payload.metrics.totalOutputTokens,
        totalCostUsd: Number((existing.totalCostUsd + payload.metrics.totalCostUsd).toFixed(6)),
        totalCacheSavingsUsd: Number(
          (existing.totalCacheSavingsUsd + (payload.metrics.totalCacheSavingsUsd || 0)).toFixed(6)
        ),
        totalSecretsRedacted: existing.totalSecretsRedacted + (payload.metrics.totalSecretsRedacted || 0),
        totalRequestsBlocked: existing.totalRequestsBlocked + (payload.metrics.totalRequestsBlocked || 0),
        rollupCount: existing.rollupCount + 1,
      };
    }
    await env.AUDIT_KV.put(totalsKey, JSON.stringify(teamTotals));
  }

  return jsonResponse(
    {
      accepted: true,
      rollupId,
      orgId,
      period,
      teamTotals,
    },
    201
  );
}

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, (m) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[m]);
}

async function handleCheckoutClaim(url, env) {
  const sessionId = (url.searchParams.get('session_id') || '').trim();
  if (!sessionId || !/^[a-zA-Z0-9_-]{6,128}$/.test(sessionId)) {
    return jsonResponse({ ready: false, error: 'Missing or invalid session_id' }, 400);
  }
  const claimed = env.LICENSES_KV ? await env.LICENSES_KV.get(`session:${sessionId}`, 'json') : null;
  if (!claimed) {
    return jsonResponse(
      { ready: false, status: 'pending', message: 'License provisioning in progress. Retry in 2 seconds.' },
      202
    );
  }
  return jsonResponse({ ready: true, ...claimed }, 200);
}

async function handleSuccessPage(url, env) {
  const sessionId = (url.searchParams.get('session_id') || '').trim();
  const claimed =
    sessionId && /^[a-zA-Z0-9_-]{6,128}$/.test(sessionId) && env.LICENSES_KV
      ? await env.LICENSES_KV.get(`session:${sessionId}`, 'json')
      : null;

  const body = claimed
    ? `<h1>TokenGuard IDE License Ready</h1>
       <p>Tier: <strong>${escapeHtml(claimed.tier.toUpperCase())}</strong> (${escapeHtml(claimed.seatCap)} developer seats) &middot; Valid until ${escapeHtml(claimed.expiresAt)}</p>
       <pre id="key" style="padding:14px;background:#111827;color:#e5e7eb;border-radius:8px;overflow:auto;user-select:all">${escapeHtml(claimed.licenseKey)}</pre>
       <button onclick="navigator.clipboard.writeText(document.getElementById('key').textContent);this.textContent='Copied!'" style="padding:10px 16px;border:0;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer">Copy License Key</button>
       <ol style="margin-top:20px;line-height:1.7">
         <li>Open VS Code, Cursor, Windsurf, or Antigravity.</li>
         <li>Run Command Palette: <code>TokenGuard: Activate Team License</code>.</li>
         <li>Paste the key above and share with up to ${escapeHtml(claimed.seatCap)} teammates.</li>
       </ol>`
    : `<h1>Finalizing Your TokenGuard IDE License...</h1>
       <p>Waiting for Stripe webhook confirmation. This page will automatically refresh in 3 seconds.</p>
       <script>setTimeout(() => location.reload(), 3000);</script>`;

  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TokenGuard IDE License</title></head><body style="font-family:system-ui,-apple-system,sans-serif;max-width:680px;margin:48px auto;padding:0 20px;color:#111827">${body}</body></html>`;
  return new Response(html, {
    status: claimed ? 200 : 202,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
  });
}

/**
 * Standard Cloudflare Worker fetch handler.
 */
export async function handleWorkerRequest(request, env) {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'GET, POST, OPTIONS',
        'access-control-allow-headers': 'content-type, authorization, stripe-signature, x-tokenguard-license',
      },
    });
  }

  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === 'GET' && path === '/health') {
    return jsonResponse({
      ok: true,
      service: 'tokenguard-ide-worker',
      version: '1.0.2',
      timestamp: new Date().toISOString(),
    });
  }

  if (request.method === 'GET' && path === '/success') {
    return handleSuccessPage(url, env);
  }

  if (request.method === 'GET' && path === '/v1/checkout/claim') {
    return handleCheckoutClaim(url, env);
  }

  if (request.method === 'POST' && path === '/webhooks/stripe') {
    return handleStripeWebhook(request, env);
  }

  if (request.method === 'POST' && path === '/v1/license/verify') {
    return handleLicenseVerify(request, env);
  }

  if (request.method === 'POST' && path === '/v1/audit/rollup') {
    return handleAuditRollup(request, env);
  }

  return jsonResponse({ error: 'Not Found' }, 404);
}

export default {
  async fetch(request, env, _ctx) {
    return handleWorkerRequest(request, env);
  },
};
