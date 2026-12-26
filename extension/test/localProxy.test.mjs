import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LocalProxy, resolveUpstreamRoute } from '../src/localProxy.mjs';
import { CostTracker } from '../src/costTracker.mjs';

const FAKE_STRIPE = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
const FAKE_AWS = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

function startMockUpstream(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const raw = Buffer.concat(chunks).toString('utf8');
      handler(req, res, raw);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test('rejects binding LocalProxy to non-loopback host', () => {
  assert.throws(() => new LocalProxy({ host: '0.0.0.0' }), /loopback/i);
});

test('redacts secrets before forwarding to upstream and persists exact cost & cache telemetry to JSONL', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tg-proxy-'));
  const jsonlPath = join(dir, 'events.jsonl');
  const receivedByUpstream = [];

  const upstream = await startMockUpstream((req, res, raw) => {
    receivedByUpstream.push({ url: req.url, body: JSON.parse(raw) });
    if (req.url === '/v1/messages') {
      const reply = JSON.stringify({
        id: 'msg_01',
        model: 'claude-sonnet-4-6',
        content: [{ type: 'text', text: 'Done' }],
        usage: {
          input_tokens: 10000,
          cache_read_input_tokens: 40000,
          cache_creation_input_tokens: 0,
          output_tokens: 2000,
        },
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(reply);
      return;
    }

    const reply = JSON.stringify({
      id: 'chatcmpl_01',
      model: 'gpt-5',
      choices: [{ message: { role: 'assistant', content: 'Fixed' } }],
      usage: {
        prompt_tokens: 20000,
        prompt_tokens_details: { cached_tokens: 10000 },
        completion_tokens: 1000,
      },
    });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(reply);
  });

  const tracker = new CostTracker({ storagePath: jsonlPath });
  const proxy = new LocalProxy({
    host: '127.0.0.1',
    port: 0,
    mode: 'redact',
    repo: 'billing-core',
    defaultUpstream: upstream.url,
    costTracker: tracker,
  });

  try {
    const addr = await proxy.start();

    // 1. OpenAI-compatible request with Stripe key & email
    const oaResp = await fetch(`${addr.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-5',
        messages: [
          {
            role: 'user',
            content: `Refactor stripe key ${FAKE_STRIPE} for customer jane@acme.com`,
          },
        ],
      }),
    });

    assert.equal(oaResp.status, 200);
    assert.equal(oaResp.headers.get('x-tokenguard-redacted-count'), '2');
    assert.equal(oaResp.headers.get('x-tokenguard-cache-hit-pct'), '50.0');

    // Verify upstream NEVER saw raw secret or email
    assert.equal(receivedByUpstream.length, 1);
    const forwardedText = receivedByUpstream[0].body.messages[0].content;
    assert.equal(forwardedText.includes(FAKE_STRIPE), false);
    assert.equal(forwardedText.includes('jane@acme.com'), false);
    assert.equal(
      forwardedText,
      'Refactor stripe key [REDACTED:STRIPE_LIVE_KEY] for customer [REDACTED:PII_EMAIL]'
    );

    // 2. Anthropic request with AWS access key
    const antResp = await fetch(`${addr.url}/v1/messages`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        messages: [{ role: 'user', content: `Rotate AWS key ${FAKE_AWS}` }],
      }),
    });

    assert.equal(antResp.status, 200);
    assert.equal(antResp.headers.get('x-tokenguard-redacted-count'), '1');
    assert.equal(antResp.headers.get('x-tokenguard-cache-hit-pct'), '80.0');
    assert.equal(
      receivedByUpstream[1].body.messages[0].content,
      'Rotate AWS key [REDACTED:AWS_ACCESS_KEY]'
    );

    // 3. Verify local JSONL telemetry persisted exact costs & ZERO prompt text
    const jsonlRaw = readFileSync(jsonlPath, 'utf8');
    assert.equal(jsonlRaw.includes('Refactor stripe'), false);
    assert.equal(jsonlRaw.includes(FAKE_STRIPE), false);
    const lines = jsonlRaw.trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.equal(lines[0].model, 'gpt-5');
    assert.equal(lines[0].cachedInputTokens, 10000);
    assert.equal(lines[0].redactedCount, 2);
    assert.equal(lines[1].model, 'claude-sonnet-4-6');
    assert.equal(lines[1].cacheHitRate, 0.8);

    // 4. Verify loopback health & stats endpoints
    const health = await (await fetch(`${addr.url}/_tokenguard/health`)).json();
    assert.equal(health.ok, true);
    const stats = await (await fetch(`${addr.url}/_tokenguard/stats`)).json();
    assert.equal(stats.requestCount, 2);
    assert.equal(stats.totalRedactions, 3);
  } finally {
    await proxy.stop();
    await upstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('strict block mode returns 403 and never calls upstream when secrets are present', async () => {
  let upstreamHits = 0;
  const upstream = await startMockUpstream((_req, res) => {
    upstreamHits += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });

  const tracker = new CostTracker();
  const proxy = new LocalProxy({
    host: '127.0.0.1',
    port: 0,
    mode: 'block',
    defaultUpstream: upstream.url,
    costTracker: tracker,
  });

  try {
    const addr = await proxy.start();
    const resp = await fetch(`${addr.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-5',
        messages: [{ role: 'user', content: `Here is ${FAKE_STRIPE}` }],
      }),
    });

    assert.equal(resp.status, 403);
    const body = await resp.json();
    assert.equal(body.error.type, 'tokenguard_secret_blocked');
    assert.equal(body.error.rules.STRIPE_LIVE_KEY, 1);
    assert.equal(JSON.stringify(body).includes(FAKE_STRIPE), false);
    assert.equal(upstreamHits, 0);
    assert.equal(tracker.getSummary().totalBlocked, 1);
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test('enforces hard daily budget cap with HTTP 429 when blockOnHardCap is enabled', async () => {
  const upstream = await startMockUpstream((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        model: 'claude-opus-4-6',
        usage: { input_tokens: 100000, output_tokens: 20000 },
      })
    );
  });

  const tracker = new CostTracker({ softDailyBudgetUsd: 1, hardDailyBudgetUsd: 2 });
  // Pre-seed $3.00 spend today
  tracker.recordEvent({
    model: 'claude-opus-4-6',
    inputTokens: 100_000,
    outputTokens: 20_000,
  });

  const proxy = new LocalProxy({
    host: '127.0.0.1',
    port: 0,
    defaultUpstream: upstream.url,
    costTracker: tracker,
    blockOnHardCap: true,
  });

  try {
    const addr = await proxy.start();
    const resp = await fetch(`${addr.url}/v1/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'claude-opus-4-6', messages: [{ role: 'user', content: 'hi' }] }),
    });

    assert.equal(resp.status, 429);
    const body = await resp.json();
    assert.equal(body.error.type, 'tokenguard_budget_exceeded');
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test('parses SSE streaming responses for Anthropic usage telemetry', async () => {
  const upstream = await startMockUpstream((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.end(
      [
        'event: message_start',
        'data: {"type":"message_start","message":{"model":"claude-sonnet-4-6","usage":{"input_tokens":2000,"cache_read_input_tokens":8000,"cache_creation_input_tokens":0}}}',
        '',
        'event: message_delta',
        'data: {"type":"message_delta","usage":{"output_tokens":500}}',
        '',
        'data: [DONE]',
        '',
      ].join('\n')
    );
  });

  const tracker = new CostTracker();
  const proxy = new LocalProxy({
    host: '127.0.0.1',
    port: 0,
    defaultUpstream: upstream.url,
    costTracker: tracker,
  });

  try {
    const addr = await proxy.start();
    const resp = await fetch(`${addr.url}/v1/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        stream: true,
        messages: [{ role: 'user', content: 'Stream test' }],
      }),
    });

    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('x-tokenguard-cache-hit-pct'), '80.0');
    const summary = tracker.getSummary();
    assert.equal(summary.totalCachedInputTokens, 8000);
    assert.equal(summary.totalOutputTokens, 500);
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test('resolveUpstreamRoute routes Anthropic, OpenRouter, and Gemini to native upstreams when defaultUpstream is OpenAI', () => {
  const defaultCfg = { defaultUpstream: 'https://api.openai.com' };

  const ant = resolveUpstreamRoute('/v1/messages', { 'anthropic-version': '2023-06-01' }, defaultCfg);
  assert.equal(ant.provider, 'anthropic');
  assert.equal(ant.baseUrl, 'https://api.anthropic.com');

  const or = resolveUpstreamRoute('/api/v1/chat/completions', {}, defaultCfg);
  assert.equal(or.provider, 'openrouter');
  assert.equal(or.baseUrl, 'https://openrouter.ai');

  const gem = resolveUpstreamRoute('/v1beta/models/gemini-2.5-pro:generateContent', {}, defaultCfg);
  assert.equal(gem.provider, 'gemini');
  assert.equal(gem.baseUrl, 'https://generativelanguage.googleapis.com');

  const oa = resolveUpstreamRoute('/v1/chat/completions', {}, defaultCfg);
  assert.equal(oa.provider, 'openai');
  assert.equal(oa.baseUrl, 'https://api.openai.com');

  // Custom enterprise gateway override still applies across providers
  const gw = resolveUpstreamRoute('/v1/messages', { 'anthropic-version': '2023-06-01' }, {
    defaultUpstream: 'https://llm-gateway.internal',
  });
  assert.equal(gw.baseUrl, 'https://llm-gateway.internal');
});
