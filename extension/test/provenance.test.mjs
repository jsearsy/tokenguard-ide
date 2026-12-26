import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateCommitTrailers,
  appendTrailersToCommitMessage,
  buildComplianceReport,
  exportReportJson,
  exportReportCsv,
  buildTeamRollupPayload,
  assertPrivacySafePayload,
} from '../src/provenance.mjs';

const SAMPLE_EVENTS = [
  {
    timestamp: '2026-12-26T10:00:00.000Z',
    repo: 'checkout-service',
    provider: 'anthropic',
    model: 'claude-sonnet-4-6',
    uncachedInputTokens: 2000,
    cachedInputTokens: 8000,
    cacheWriteTokens: 0,
    totalInputTokens: 10000,
    outputTokens: 500,
    totalCostUsd: 0.0159,
    cacheHitRate: 0.8,
    cacheSavingsUsd: 0.0216,
    redactedCount: 2,
    redactedRules: { STRIPE_LIVE_KEY: 1, PII_EMAIL: 1 },
    blocked: false,
    status: 'redacted',
  },
  {
    timestamp: '2026-12-26T10:05:00.000Z',
    repo: 'checkout-service',
    provider: 'openai',
    model: 'gpt-5',
    uncachedInputTokens: 5000,
    cachedInputTokens: 5000,
    cacheWriteTokens: 0,
    totalInputTokens: 10000,
    outputTokens: 1000,
    totalCostUsd: 0.025625,
    cacheHitRate: 0.5,
    cacheSavingsUsd: 0.009375,
    redactedCount: 0,
    redactedRules: {},
    blocked: false,
    status: 'clean',
  },
];

test('generates privacy-safe Git commit trailers and updates commit messages idempotently', () => {
  const trailers = generateCommitTrailers(SAMPLE_EVENTS);
  assert.equal(trailers.lines[0], 'AI-Assisted: claude-sonnet-4-6, gpt-5');
  assert.equal(trailers.lines[1], 'AI-Secret-Scan: clean (2 redacted, 0 blocked)');
  assert.equal(trailers.lines[2], 'AI-Session-Cost-USD: 0.0415');
  assert.equal(trailers.lines[3], 'AI-Cache-Hit-Rate: 65.0%');

  const first = appendTrailersToCommitMessage('feat: add checkout retry backoff', SAMPLE_EVENTS);
  const second = appendTrailersToCommitMessage(first, SAMPLE_EVENTS);
  assert.equal(first, second);
  assert.equal((second.match(/AI-Assisted:/g) || []).length, 1);
});

test('exports tamper-evident SOC 2 / ISO 42001 JSON and CSV reports with zero code content', () => {
  // Inject a forbidden field into raw input to verify sanitizer strips it cleanly
  const dirtyInput = SAMPLE_EVENTS.map((e) => ({
    ...e,
    prompt: 'THIS PROMPT MUST NEVER APPEAR IN REPORT',
    sourceCode: 'const secret = 123;',
  }));

  const report = buildComplianceReport({
    events: dirtyInput,
    repo: 'checkout-service',
    orgId: 'org_acme',
  });

  assert.ok(report.reportId.startsWith('tg-audit-'));
  assert.match(report.integritySha256, /^[a-f0-9]{64}$/);
  assert.equal(report.privacyAttestation.zeroSourceCodeIncluded, true);
  assert.equal(report.summary.totalEvents, 2);
  assert.equal(report.summary.totalSecretsRedacted, 2);
  assert.deepEqual(report.summary.modelsUsed, ['claude-sonnet-4-6', 'gpt-5']);

  const jsonStr = exportReportJson(report);
  assert.equal(jsonStr.includes('THIS PROMPT MUST NEVER APPEAR'), false);
  assert.equal(jsonStr.includes('sourceCode'), false);

  const csvStr = exportReportCsv(report);
  const lines = csvStr.trim().split('\n');
  assert.equal(lines.length, 3); // header + 2 rows
  assert.ok(lines[0].startsWith('report_id,timestamp,org_id,repo,provider,model'));
  assert.ok(lines[1].includes('PII_EMAIL:1;STRIPE_LIVE_KEY:1'));
  assert.equal(csvStr.includes('THIS PROMPT MUST NEVER APPEAR'), false);
});

test('escapes CSV formula injection attempts in repo/org metadata', () => {
  const report = buildComplianceReport({
    events: [{ ...SAMPLE_EVENTS[0], repo: '=CMD|calc!A0' }],
    repo: '=CMD|calc!A0',
    orgId: '+EVIL',
  });
  const csvStr = exportReportCsv(report);
  assert.ok(csvStr.includes("'+EVIL"));
  assert.ok(csvStr.includes("'=CMD|calc!A0"));
});

test('assertPrivacySafePayload rejects forbidden fields and raw secrets', () => {
  assert.throws(
    () => assertPrivacySafePayload({ prompt: 'hello' }),
    /forbidden field "prompt"/i
  );
  const fakeKey = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
  assert.throws(
    () => assertPrivacySafePayload({ note: `leaked ${fakeKey}` }),
    /raw secret detected/i
  );
});

test('buildTeamRollupPayload creates privacy-safe hashed rollup', () => {
  const rollup = buildTeamRollupPayload({
    events: SAMPLE_EVENTS,
    repo: 'checkout-service',
    orgId: 'org_acme',
    period: '2026-12-26',
  });

  assert.equal(rollup.orgId, 'org_acme');
  assert.equal(rollup.period, '2026-12-26');
  assert.match(rollup.repoHash, /^[a-f0-9]{16}$/);
  assert.equal(rollup.metrics.requestCount, 2);
  assert.equal(rollup.metrics.totalSecretsRedacted, 2);
});
