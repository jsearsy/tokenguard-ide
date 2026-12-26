import test from 'node:test';
import assert from 'node:assert/strict';
import { startWorkerNodeServer } from '../src/nodeServer.mjs';
import { mintLicenseKey, signStripeWebhookPayload } from '../src/crypto.mjs';

test('GET /health returns worker status', async () => {
  const srv = await startWorkerNodeServer({ port: 0 });
  try {
    const resp = await fetch(`${srv.url}/health`);
    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.equal(body.ok, true);
    assert.equal(body.service, 'tokenguard-ide-worker');
  } finally {
    await srv.close();
  }
});

test('Stripe webhook rejects invalid or replayed signatures with 401', async () => {
  const srv = await startWorkerNodeServer({ port: 0 });
  try {
    const payload = JSON.stringify({ id: 'evt_bad', type: 'checkout.session.completed', data: { object: {} } });

    // Missing signature
    const r1 = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: payload,
    });
    assert.equal(r1.status, 401);

    // Tampered signature
    const badSig = await signStripeWebhookPayload(payload, 'wrong_secret');
    const r2 = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': badSig },
      body: payload,
    });
    assert.equal(r2.status, 401);

    // Expired timestamp (> 5 minutes old)
    const oldTs = Math.floor(Date.now() / 1000) - 600;
    const oldSig = await signStripeWebhookPayload(payload, srv.env.STRIPE_WEBHOOK_SECRET, oldTs);
    const r3 = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': oldSig },
      body: payload,
    });
    assert.equal(r3.status, 401);
  } finally {
    await srv.close();
  }
});

test('full Stripe webhook -> license mint -> license verification -> seat cap -> revocation round-trip', async () => {
  const srv = await startWorkerNodeServer({ port: 0 });
  try {
    // 1. Provision $59/mo Team plan (10 seats)
    const teamEvent = JSON.stringify({
      id: 'evt_team_1',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_team_1',
          subscription: 'sub_team_123',
          amount_total: 5900,
          metadata: { org_id: 'org_alpha', tier: 'team' },
        },
      },
    });
    const teamSig = await signStripeWebhookPayload(teamEvent, srv.env.STRIPE_WEBHOOK_SECRET);
    const teamWh = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': teamSig },
      body: teamEvent,
    });
    assert.equal(teamWh.status, 200);
    const teamJson = await teamWh.json();
    const teamKey = teamJson.provisioned.licenseKey;
    assert.ok(teamKey.startsWith('TG-TEAM-'));
    assert.equal(teamJson.provisioned.seatCap, 10);

    // 2. Provision $149/mo Org plan (40 seats)
    const orgEvent = JSON.stringify({
      id: 'evt_org_1',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_org_1',
          subscription: 'sub_org_456',
          amount_total: 14900,
          metadata: { org_id: 'org_enterprise', tier: 'org' },
        },
      },
    });
    const orgSig = await signStripeWebhookPayload(orgEvent, srv.env.STRIPE_WEBHOOK_SECRET);
    const orgWh = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': orgSig },
      body: orgEvent,
    });
    assert.equal(orgWh.status, 200);
    const orgJson = await orgWh.json();
    assert.ok(orgJson.provisioned.licenseKey.startsWith('TG-ORG-'));
    assert.equal(orgJson.provisioned.seatCap, 40);

    // 3. Verify Team license up to 10 unique developer machines
    for (let i = 1; i <= 10; i += 1) {
      const vResp = await fetch(`${srv.url}/v1/license/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ licenseKey: teamKey, machineId: `dev_machine_${i}` }),
      });
      assert.equal(vResp.status, 200);
      const vJson = await vResp.json();
      assert.equal(vJson.valid, true);
      assert.equal(vJson.seatsUsed, i);
      assert.equal(vJson.seatCap, 10);
    }

    // Re-verifying an existing seat succeeds
    const existingSeatResp = await fetch(`${srv.url}/v1/license/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ licenseKey: teamKey, machineId: 'dev_machine_3' }),
    });
    assert.equal(existingSeatResp.status, 200);

    // 11th distinct machine is blocked by 10-seat cap
    const overCapResp = await fetch(`${srv.url}/v1/license/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ licenseKey: teamKey, machineId: 'dev_machine_11' }),
    });
    assert.equal(overCapResp.status, 403);
    const overCapJson = await overCapResp.json();
    assert.equal(overCapJson.valid, false);
    assert.match(overCapJson.error, /Seat cap exceeded/i);

    // 4. Tampered license key rejected
    const tampered = `${teamKey.slice(0, -4)}AAAA`;
    const tamperedResp = await fetch(`${srv.url}/v1/license/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ licenseKey: tampered }),
    });
    assert.equal(tamperedResp.status, 401);

    // 5. Expired license key rejected
    const expired = await mintLicenseKey(
      {
        id: 'lic_expired',
        orgId: 'org_old',
        tier: 'team',
        seatCap: 10,
        iat: 1700000000,
        exp: 1700003600,
      },
      srv.env.LICENSE_SIGNING_SECRET
    );
    const expResp = await fetch(`${srv.url}/v1/license/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ licenseKey: expired.licenseKey }),
    });
    assert.equal(expResp.status, 401);
    assert.match((await expResp.json()).error, /expired/i);

    // 6. Subscription cancellation revokes license
    const cancelEvent = JSON.stringify({
      id: 'evt_cancel_1',
      type: 'customer.subscription.deleted',
      data: { object: { id: 'sub_team_123' } },
    });
    const cancelSig = await signStripeWebhookPayload(cancelEvent, srv.env.STRIPE_WEBHOOK_SECRET);
    const cancelWh = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': cancelSig },
      body: cancelEvent,
    });
    assert.equal(cancelWh.status, 200);
    assert.equal((await cancelWh.json()).revoked, true);

    const postRevoke = await fetch(`${srv.url}/v1/license/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ licenseKey: teamKey, machineId: 'dev_machine_1' }),
    });
    assert.equal(postRevoke.status, 403);
    assert.match((await postRevoke.json()).error, /revoked/i);
  } finally {
    await srv.close();
  }
});

test('POST /v1/audit/rollup accepts privacy-safe metadata and rejects raw code, prompts, or secrets with 422', async () => {
  const srv = await startWorkerNodeServer({ port: 0 });
  try {
    const { licenseKey } = await mintLicenseKey(
      {
        id: 'lic_rollup_1',
        orgId: 'org_rollup',
        tier: 'team',
        seatCap: 10,
        exp: Math.floor(Date.now() / 1000) + 86400,
      },
      srv.env.LICENSE_SIGNING_SECRET
    );

    const validPayload = {
      schemaVersion: '1.0.0',
      orgId: 'org_rollup',
      repoHash: 'a1b2c3d4e5f60718',
      period: '2026-12-26',
      metrics: {
        requestCount: 12,
        totalInputTokens: 120000,
        totalCachedInputTokens: 90000,
        totalOutputTokens: 8000,
        overallCacheHitRate: 0.75,
        totalCostUsd: 0.48,
        totalCacheSavingsUsd: 0.243,
        totalSecretsRedacted: 3,
        totalRequestsBlocked: 1,
      },
      modelsUsed: ['claude-sonnet-4-6', 'gpt-5'],
      redactionBreakdown: { STRIPE_LIVE_KEY: 2, PII_EMAIL: 1 },
    };

    // First clean rollup succeeds (201)
    const r1 = await fetch(`${srv.url}/v1/audit/rollup`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${licenseKey}`,
      },
      body: JSON.stringify(validPayload),
    });
    assert.equal(r1.status, 201);
    const j1 = await r1.json();
    assert.equal(j1.accepted, true);
    assert.equal(j1.teamTotals.requestCount, 12);
    assert.equal(j1.teamTotals.totalCostUsd, 0.48);

    // Second clean rollup aggregates team totals
    const r2 = await fetch(`${srv.url}/v1/audit/rollup`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${licenseKey}`,
      },
      body: JSON.stringify(validPayload),
    });
    assert.equal(r2.status, 201);
    const j2 = await r2.json();
    assert.equal(j2.teamTotals.requestCount, 24);
    assert.equal(j2.teamTotals.rollupCount, 2);

    // Reject payload with forbidden "code" / "prompt" field (422)
    const withCode = await fetch(`${srv.url}/v1/audit/rollup`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${licenseKey}`,
      },
      body: JSON.stringify({ ...validPayload, code: 'export const x = 1;' }),
    });
    assert.equal(withCode.status, 422);

    // Reject payload with raw secret smuggled inside modelsUsed (422)
    const fakeSecret = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
    const withSecret = await fetch(`${srv.url}/v1/audit/rollup`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${licenseKey}`,
      },
      body: JSON.stringify({ ...validPayload, modelsUsed: [fakeSecret] }),
    });
    assert.equal(withSecret.status, 422);

    // Reject payload with source code syntax smuggled in a metadata string (422)
    const withSnippet = await fetch(`${srv.url}/v1/audit/rollup`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${licenseKey}`,
      },
      body: JSON.stringify({
        ...validPayload,
        modelsUsed: ['function leakData() { return 42; }'],
      }),
    });
    assert.equal(withSnippet.status, 422);
  } finally {
    await srv.close();
  }
});

test('GET /v1/checkout/claim and /success deliver minted license key after checkout.session.completed', async () => {
  const srv = await startWorkerNodeServer({ port: 0 });
  try {
    const pending = await fetch(`${srv.url}/v1/checkout/claim?session_id=cs_live_test_999`);
    assert.equal(pending.status, 202);

    const checkoutEvent = JSON.stringify({
      id: 'evt_claim_1',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_live_test_999',
          subscription: 'sub_claim_999',
          customer_email: 'buyer@startup.io',
          amount_total: 5900,
          metadata: { tier: 'team' },
        },
      },
    });
    const sig = await signStripeWebhookPayload(checkoutEvent, srv.env.STRIPE_WEBHOOK_SECRET);
    const wh = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': sig },
      body: checkoutEvent,
    });
    assert.equal(wh.status, 200);
    const whJson = await wh.json();

    const claim = await fetch(`${srv.url}/v1/checkout/claim?session_id=cs_live_test_999`);
    assert.equal(claim.status, 200);
    const claimJson = await claim.json();
    assert.equal(claimJson.ready, true);
    assert.equal(claimJson.licenseKey, whJson.provisioned.licenseKey);

    const htmlRes = await fetch(`${srv.url}/success?session_id=cs_live_test_999`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /TokenGuard IDE License Ready/);
    assert.ok(html.includes(whJson.provisioned.licenseKey));
  } finally {
    await srv.close();
  }
});

test('renewed subscription honors existing license key past original exp and returns refreshedLicenseKey', async () => {
  const srv = await startWorkerNodeServer({ port: 0 });
  try {
    // Mint an already-expired initial token for license id lic_renew_1
    const oldToken = await mintLicenseKey(
      {
        id: 'lic_renew_1',
        orgId: 'org_renew',
        tier: 'team',
        seatCap: 10,
        iat: 1700000000,
        exp: 1700003600,
        subId: 'sub_renew_1',
      },
      srv.env.LICENSE_SIGNING_SECRET
    );

    // Seed KV mapping so invoice.paid renews the exact same licenseId
    await srv.env.LICENSES_KV.put('sub:sub_renew_1', 'lic_renew_1');
    const futureExp = Math.floor(Date.now() / 1000) + 35 * 24 * 3600;
    const renewalEvent = JSON.stringify({
      id: 'evt_renew_1',
      type: 'invoice.paid',
      data: {
        object: {
          subscription: 'sub_renew_1',
          customer: 'org_renew',
          amount_paid: 5900,
          lines: { data: [{ period: { end: futureExp } }] },
        },
      },
    });
    const sig = await signStripeWebhookPayload(renewalEvent, srv.env.STRIPE_WEBHOOK_SECRET);
    const wh = await fetch(`${srv.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': sig },
      body: renewalEvent,
    });
    assert.equal(wh.status, 200);

    // Original developer key must still verify cleanly and receive a refreshedLicenseKey
    const vResp = await fetch(`${srv.url}/v1/license/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ licenseKey: oldToken.licenseKey, machineId: 'dev_renew_1' }),
    });
    assert.equal(vResp.status, 200);
    const vJson = await vResp.json();
    assert.equal(vJson.valid, true);
    assert.ok(vJson.refreshedLicenseKey?.startsWith('TG-TEAM-'));
  } finally {
    await srv.close();
  }
});
