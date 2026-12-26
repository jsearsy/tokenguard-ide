import test from 'node:test';
import assert from 'node:assert/strict';
import {
  scanAndRedactText,
  scanAndRedactJson,
  shannonEntropy,
} from '../src/secretFirewall.mjs';

// Construct synthetic credentials dynamically so automated repository scanners never mistake fixtures for live keys.
const FAKE_OPENAI_KEY = ['sk', 'proj', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'].join('-');
const FAKE_ANTHROPIC_KEY = ['sk', 'ant', 'api03', 'XyZ9876543210aBcDeFgHiJkLmNoPqRs'].join('-');
const FAKE_AWS_ACCESS = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const FAKE_AWS_SECRET = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
const FAKE_GH_CLASSIC = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyzABCD'].join('_');
const FAKE_GH_PAT = ['github', 'pat', '11ABCDEFG0123456789_abcdefghijklmnop'].join('_');
const FAKE_STRIPE_LIVE = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
const FAKE_STRIPE_RESTRICTED = ['rk', 'live', '51ZyXwVuTsRqPoNmLkJiHgFeDc'].join('_');
const FAKE_STRIPE_WHSEC = ['whsec', '0123456789abcdefABCDEF0123456789'].join('_');
const FAKE_SLACK = ['xoxb', '123456789012', '1234567890123', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');
const FAKE_JWT = [
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ',
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
].join('.');
const FAKE_PEM = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'MIIEowIBAAKCAQEAv8syntheticKeyMaterialLineOne0123456789abcdef',
  '-----END RSA PRIVATE KEY-----',
].join('\n');
const FAKE_DB_URL = 'postgresql://prod_admin:Sup3rS3cretPass!@db.internal.acme.com:5432/billing';

test('detects and deterministically redacts all supported credential & PII types', () => {
  const input = [
    `OPENAI=${FAKE_OPENAI_KEY}`,
    `ANTHROPIC=${FAKE_ANTHROPIC_KEY}`,
    `AWS_ID=${FAKE_AWS_ACCESS}`,
    `AWS_SECRET_ACCESS_KEY=${FAKE_AWS_SECRET}`,
    `GH1=${FAKE_GH_CLASSIC}`,
    `GH2=${FAKE_GH_PAT}`,
    `STRIPE1=${FAKE_STRIPE_LIVE}`,
    `STRIPE2=${FAKE_STRIPE_RESTRICTED}`,
    `STRIPE_WH=${FAKE_STRIPE_WHSEC}`,
    `SLACK=${FAKE_SLACK}`,
    `AUTH=${FAKE_JWT}`,
    FAKE_PEM,
    `DB=${FAKE_DB_URL}`,
    'CUSTOM_DB_PASSWORD=myStrongEnvPassword99',
    'Contact alice.smith@acme-corp.io or SSN 123-45-6789',
  ].join('\n');

  const res = scanAndRedactText(input);

  assert.equal(res.hasSecrets, true);
  assert.ok(res.redactedText.includes('[REDACTED:OPENAI_API_KEY]'));
  assert.ok(res.redactedText.includes('[REDACTED:ANTHROPIC_API_KEY]'));
  assert.ok(res.redactedText.includes('[REDACTED:AWS_ACCESS_KEY]'));
  assert.ok(res.redactedText.includes('[REDACTED:AWS_SECRET_KEY]'));
  assert.ok(res.redactedText.includes('[REDACTED:GITHUB_TOKEN]'));
  assert.ok(res.redactedText.includes('[REDACTED:STRIPE_LIVE_KEY]'));
  assert.ok(res.redactedText.includes('[REDACTED:STRIPE_WEBHOOK_SECRET]'));
  assert.ok(res.redactedText.includes('[REDACTED:SLACK_TOKEN]'));
  assert.ok(res.redactedText.includes('[REDACTED:JWT_TOKEN]'));
  assert.ok(res.redactedText.includes('[REDACTED:PRIVATE_KEY]'));
  assert.ok(res.redactedText.includes('[REDACTED:DATABASE_URL]'));
  assert.ok(res.redactedText.includes('CUSTOM_DB_PASSWORD=[REDACTED:ENV_SECRET]'));
  assert.ok(res.redactedText.includes('[REDACTED:PII_EMAIL]'));
  assert.ok(res.redactedText.includes('[REDACTED:PII_SSN]'));

  // Ensure zero raw secrets survive in redacted output
  for (const raw of [
    FAKE_OPENAI_KEY,
    FAKE_ANTHROPIC_KEY,
    FAKE_AWS_ACCESS,
    FAKE_AWS_SECRET,
    FAKE_GH_CLASSIC,
    FAKE_GH_PAT,
    FAKE_STRIPE_LIVE,
    FAKE_STRIPE_RESTRICTED,
    FAKE_STRIPE_WHSEC,
    FAKE_SLACK,
    FAKE_JWT,
    FAKE_DB_URL,
    'myStrongEnvPassword99',
    'alice.smith@acme-corp.io',
    '123-45-6789',
  ]) {
    assert.equal(res.redactedText.includes(raw), false, `Raw secret leaked: ${raw.slice(0, 12)}`);
  }

  assert.equal(res.countsByRule.STRIPE_LIVE_KEY, 2);
  assert.equal(res.countsByRule.GITHUB_TOKEN, 2);
});

test('Shannon entropy detector flags unlabelled high-entropy secrets', () => {
  const highEntropyToken = 'a8F2kL9mN4pQ7rS1tU5vW8xY2zB6cD0e+9H3jK';
  assert.ok(shannonEntropy(highEntropyToken) > 4.5);

  const hex256Secret = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
  const prompt = `Pass header token ${highEntropyToken} and signing digest ${hex256Secret}`;
  const res = scanAndRedactText(prompt, { redactPii: false, enableEntropy: true });

  assert.equal(res.hasSecrets, true);
  assert.equal(res.countsByRule.HIGH_ENTROPY_SECRET, 2);
  assert.equal(res.redactedText.includes(highEntropyToken), false);
  assert.equal(res.redactedText.includes(hex256Secret), false);
  assert.ok(res.redactedText.includes('[REDACTED:HIGH_ENTROPY_SECRET]'));
});

test('avoids false positives on ordinary source code, UUIDs, URLs, paths, and git SHAs', () => {
  const safeCode = [
    'import { calculateMonthlyBudgetSummary } from "./src/analytics/budgetSummaryCalculator.mjs";',
    'const requestId = "550e8400-e29b-41d4-a716-446655440000";',
    'const docsUrl = "https://docs.example.com/api/v2/prompt-caching-overview";',
    'const commitSha = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";',
    'const DEFAULT_ENTROPY_THRESHOLD_VALUE = 4.2;',
    'const alreadyClean = "[REDACTED:STRIPE_LIVE_KEY]";',
    'export function processInvoiceLineItems(customerRecord) { return customerRecord.totalCents; }',
  ].join('\n');

  const res = scanAndRedactText(safeCode);
  assert.equal(res.hasSecrets, false, `Unexpected findings: ${JSON.stringify(res.findings)}`);
  assert.equal(res.redactedText, safeCode);
});

test('honors custom ignore allowlists and redactPii toggle', () => {
  const text = `Send alert to dev@example.com with key ${FAKE_STRIPE_LIVE}`;
  const res = scanAndRedactText(text, {
    redactPii: false,
    ignorePatterns: [FAKE_STRIPE_LIVE],
  });
  assert.equal(res.hasSecrets, false);
  assert.equal(res.redactedText, text);

  const regexIgnored = scanAndRedactText('Email ops@internal.local', {
    ignorePatterns: ['/@internal\\.local$/'],
  });
  assert.equal(regexIgnored.hasSecrets, false);
});

test('recursively scans and redacts nested OpenAI/Anthropic JSON payloads', () => {
  const payload = {
    model: 'claude-sonnet-4-6',
    system: `Connect to ${FAKE_DB_URL}`,
    messages: [
      {
        role: 'user',
        content: [
          { type: 'text', text: `Debug Stripe key ${FAKE_STRIPE_LIVE} for user bob@acme.io` },
        ],
      },
    ],
  };

  const res = scanAndRedactJson(payload);
  assert.equal(res.hasSecrets, true);
  assert.equal(res.findings.length, 3);
  assert.equal(res.redactedPayload.system, 'Connect to [REDACTED:DATABASE_URL]');
  assert.equal(
    res.redactedPayload.messages[0].content[0].text,
    'Debug Stripe key [REDACTED:STRIPE_LIVE_KEY] for user [REDACTED:PII_EMAIL]'
  );
  assert.equal(res.redactedPayload.model, 'claude-sonnet-4-6');
});
