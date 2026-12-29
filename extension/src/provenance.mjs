import { createHash } from 'node:crypto';
import { scanAndRedactText } from './secretFirewall.mjs';

export const PROVENANCE_SCHEMA_VERSION = '1.0.0';

const FORBIDDEN_FIELDS = new Set([
  'prompt',
  'prompts',
  'messages',
  'code',
  'source',
  'sourceCode',
  'diff',
  'patch',
  'response',
  'completion',
  'content',
  'rawSecret',
  'secretValue',
]);

const TRAILER_KEYS = [
  'AI-Assisted',
  'AI-Secret-Scan',
  'AI-Session-Cost-USD',
  'AI-Cache-Hit-Rate',
];

function roundUsd(value, decimals = 6) {
  return Number((Number(value) || 0).toFixed(decimals));
}

const SAFE_HASH_FIELDS = new Set([
  'integritySha256',
  'reportIntegritySha256',
  'repoHash',
]);

/**
 * Verify that an object contains zero forbidden source/prompt fields and zero raw secrets.
 * Throws if privacy invariant is violated.
 * @param {any} payload
 */
export function assertPrivacySafePayload(payload) {
  function walk(node, path, keyName = '') {
    if (typeof node === 'string') {
      if (
        (SAFE_HASH_FIELDS.has(keyName) && /^[a-f0-9]{16,64}$/.test(node)) ||
        (keyName === 'reportId' && /^tg-audit-[a-f0-9]{16}$/.test(node))
      ) {
        return;
      }
      const scan = scanAndRedactText(node, { redactPii: false, enableEntropy: true });
      if (scan.hasSecrets) {
        const rules = Object.keys(scan.countsByRule).join(', ');
        throw new Error(`Privacy guard rejected export: raw secret detected at ${path} (${rules})`);
      }
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, idx) => walk(item, `${path}[${idx}]`));
      return;
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        if (FORBIDDEN_FIELDS.has(k)) {
          throw new Error(`Privacy guard rejected export: forbidden field "${k}" at ${path}`);
        }
        walk(v, `${path}.${k}`, k);
      }
    }
  }
  walk(payload, '$');
}

/**
 * Generate privacy-safe Git commit trailers summarizing AI session activity.
 * @param {Array<object>} events
 * @returns {{ lines: string[], text: string, metadata: object }}
 */
export function generateCommitTrailers(events = []) {
  const models = new Set();
  let totalCostUsd = 0;
  let totalInput = 0;
  let totalCached = 0;
  let totalRedacted = 0;
  let totalBlocked = 0;

  for (const ev of events) {
    if (ev.model && ev.model !== 'unknown' && ev.model !== 'budget-blocked') {
      models.add(ev.model);
    }
    totalCostUsd += Number(ev.totalCostUsd || 0);
    totalInput += Number(ev.totalInputTokens || 0);
    totalCached += Number(ev.cachedInputTokens || 0);
    totalRedacted += Number(ev.redactedCount || 0);
    if (ev.blocked) totalBlocked += 1;
  }

  const modelList = models.size > 0 ? [...models].sort().join(', ') : 'none';
  const cacheHitPct = totalInput > 0 ? ((totalCached / totalInput) * 100).toFixed(1) : '0.0';
  const scanSummary =
    totalRedacted === 0 && totalBlocked === 0
      ? 'clean'
      : `clean (${totalRedacted} redacted, ${totalBlocked} blocked)`;

  const lines = [
    `AI-Assisted: ${modelList}`,
    `AI-Secret-Scan: ${scanSummary}`,
    `AI-Session-Cost-USD: ${totalCostUsd.toFixed(4)}`,
    `AI-Cache-Hit-Rate: ${cacheHitPct}%`,
  ];

  return {
    lines,
    text: lines.join('\n'),
    metadata: {
      models: [...models].sort(),
      totalCostUsd: roundUsd(totalCostUsd, 4),
      cacheHitPct: Number(cacheHitPct),
      totalRedacted,
      totalBlocked,
    },
  };
}

/**
 * Append or idempotently update AI provenance trailers at the end of a Git commit message.
 * @param {string} commitMessage
 * @param {Array<object>} events
 * @returns {string}
 */
export function appendTrailersToCommitMessage(commitMessage, events = []) {
  const baseLines = String(commitMessage || '')
    .trimEnd()
    .split('\n')
    .filter((line) => !TRAILER_KEYS.some((key) => line.startsWith(`${key}:`)));

  while (baseLines.length > 0 && baseLines[baseLines.length - 1].trim() === '') {
    baseLines.pop();
  }

  const { text } = generateCommitTrailers(events);
  if (baseLines.length === 0) return `${text}\n`;
  return `${baseLines.join('\n')}\n\n${text}\n`;
}

function sanitizeEventRecord(ev) {
  const redactedRules = {};
  if (ev.redactedRules && typeof ev.redactedRules === 'object') {
    for (const [ruleId, count] of Object.entries(ev.redactedRules)) {
      if (/^[A-Z0-9_]+$/.test(ruleId) && Number.isFinite(Number(count))) {
        redactedRules[ruleId] = Number(count);
      }
    }
  }

  return {
    timestamp: String(ev.timestamp || new Date().toISOString()),
    repo: String(ev.repo || 'default'),
    provider: String(ev.provider || 'unknown'),
    model: String(ev.model || 'unknown'),
    uncachedInputTokens: Number(ev.uncachedInputTokens || 0),
    cachedInputTokens: Number(ev.cachedInputTokens || 0),
    cacheWriteTokens: Number(ev.cacheWriteTokens || 0),
    outputTokens: Number(ev.outputTokens || 0),
    totalCostUsd: roundUsd(ev.totalCostUsd, 6),
    cacheHitRate: Number(Number(ev.cacheHitRate || 0).toFixed(4)),
    cacheSavingsUsd: roundUsd(ev.cacheSavingsUsd, 6),
    redactedCount: Number(ev.redactedCount || 0),
    redactedRules,
    blocked: Boolean(ev.blocked),
    status: String(ev.status || 'clean'),
  };
}

/**
 * Build a tamper-evident, zero-code SOC 2 & ISO/IEC 42001 compliance report.
 */
export function buildComplianceReport({
  events = [],
  repo = 'all',
  orgId = 'local',
  periodStart,
  periodEnd,
  framework = 'SOC2+ISO42001',
  generatedAt = new Date().toISOString(),
} = {}) {
  const records = events.map(sanitizeEventRecord);

  let totalCostUsd = 0;
  let totalCacheSavingsUsd = 0;
  let totalInputTokens = 0;
  let totalCachedInputTokens = 0;
  let totalOutputTokens = 0;
  let totalRedactions = 0;
  let totalBlocked = 0;
  const modelsUsed = new Set();
  const providersUsed = new Set();
  const redactionBreakdown = {};

  for (const r of records) {
    totalCostUsd += r.totalCostUsd;
    totalCacheSavingsUsd += r.cacheSavingsUsd;
    totalInputTokens += r.uncachedInputTokens + r.cachedInputTokens + r.cacheWriteTokens;
    totalCachedInputTokens += r.cachedInputTokens;
    totalOutputTokens += r.outputTokens;
    totalRedactions += r.redactedCount;
    if (r.blocked) totalBlocked += 1;
    if (r.model && r.model !== 'unknown') modelsUsed.add(r.model);
    if (r.provider && r.provider !== 'unknown') providersUsed.add(r.provider);
    for (const [rule, cnt] of Object.entries(r.redactedRules)) {
      redactionBreakdown[rule] = (redactionBreakdown[rule] ?? 0) + cnt;
    }
  }

  const timestamps = records.map((r) => r.timestamp).sort();
  const effectiveStart = periodStart || timestamps[0] || generatedAt;
  const effectiveEnd = periodEnd || timestamps[timestamps.length - 1] || generatedAt;

  const corePayload = {
    schemaVersion: PROVENANCE_SCHEMA_VERSION,
    framework,
    generatedAt,
    orgId: String(orgId),
    repo: String(repo),
    periodStart: effectiveStart,
    periodEnd: effectiveEnd,
    privacyAttestation: {
      zeroSourceCodeIncluded: true,
      zeroPromptContentIncluded: true,
      zeroRawSecretsIncluded: true,
      localFirewallEnforced: true,
    },
    controls: [
      { id: 'SOC2-CC6.1', description: 'Logical access & credential leakage prevention via local prompt firewall' },
      { id: 'SOC2-CC7.2', description: 'Continuous AI spend & anomaly monitoring' },
      { id: 'SOC2-CC8.1', description: 'Change management provenance for AI-assisted commits' },
      { id: 'ISO42001-A.6.2', description: 'AI system lifecycle documentation & model inventory' },
      { id: 'ISO42001-A.8.4', description: 'AI operational data protection & PII redaction' },
      { id: 'ISO42001-A.9.3', description: 'AI usage auditability and cost governance' },
    ],
    summary: {
      totalEvents: records.length,
      modelsUsed: [...modelsUsed].sort(),
      providersUsed: [...providersUsed].sort(),
      totalInputTokens,
      totalCachedInputTokens,
      totalOutputTokens,
      overallCacheHitRate:
        totalInputTokens > 0 ? Number((totalCachedInputTokens / totalInputTokens).toFixed(4)) : 0,
      totalCostUsd: roundUsd(totalCostUsd, 6),
      totalCacheSavingsUsd: roundUsd(totalCacheSavingsUsd, 6),
      totalSecretsRedacted: totalRedactions,
      totalRequestsBlocked: totalBlocked,
      redactionBreakdown,
    },
    events: records,
  };

  assertPrivacySafePayload(corePayload);

  const canonical = JSON.stringify(corePayload);
  const integritySha256 = createHash('sha256').update(canonical).digest('hex');
  const reportId = `tg-audit-${integritySha256.slice(0, 16)}`;

  return {
    reportId,
    integritySha256,
    ...corePayload,
  };
}

export function exportReportJson(report) {
  assertPrivacySafePayload(report);
  return `${JSON.stringify(report, null, 2)}\n`;
}

function escapeCsvCell(value) {
  let str = String(value ?? '');
  // Neutralize CSV formula injection in spreadsheet tools
  if (/^[=+\-@\t\r]/.test(str) && !/^-\d+(\.\d+)?$/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportReportCsv(report) {
  assertPrivacySafePayload(report);

  const headers = [
    'report_id',
    'timestamp',
    'org_id',
    'repo',
    'provider',
    'model',
    'uncached_input_tokens',
    'cached_input_tokens',
    'cache_write_tokens',
    'output_tokens',
    'cache_hit_rate',
    'cost_usd',
    'cache_savings_usd',
    'secrets_redacted',
    'redacted_rules',
    'blocked',
    'status',
  ];

  const rows = [headers.join(',')];
  for (const ev of report.events || []) {
    const ruleSummary = Object.entries(ev.redactedRules || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}:${v}`)
      .join(';');

    const cells = [
      report.reportId,
      ev.timestamp,
      report.orgId,
      ev.repo,
      ev.provider,
      ev.model,
      ev.uncachedInputTokens,
      ev.cachedInputTokens,
      ev.cacheWriteTokens,
      ev.outputTokens,
      ev.cacheHitRate,
      ev.totalCostUsd,
      ev.cacheSavingsUsd,
      ev.redactedCount,
      ruleSummary,
      ev.blocked,
      ev.status,
    ];
    rows.push(cells.map(escapeCsvCell).join(','));
  }

  return `${rows.join('\n')}\n`;
}

/**
 * Build a strictly privacy-safe team audit rollup payload suitable for POST /v1/audit/rollup.
 */
export function buildTeamRollupPayload({ events = [], repo = 'default', orgId, period }) {
  const report = buildComplianceReport({ events, repo, orgId });
  const payload = {
    schemaVersion: PROVENANCE_SCHEMA_VERSION,
    orgId: report.orgId,
    repoHash: createHash('sha256').update(String(repo)).digest('hex').slice(0, 16),
    period: period || report.periodEnd.slice(0, 10),
    metrics: {
      requestCount: report.summary.totalEvents,
      totalInputTokens: report.summary.totalInputTokens,
      totalCachedInputTokens: report.summary.totalCachedInputTokens,
      totalOutputTokens: report.summary.totalOutputTokens,
      overallCacheHitRate: report.summary.overallCacheHitRate,
      totalCostUsd: report.summary.totalCostUsd,
      totalCacheSavingsUsd: report.summary.totalCacheSavingsUsd,
      totalSecretsRedacted: report.summary.totalSecretsRedacted,
      totalRequestsBlocked: report.summary.totalRequestsBlocked,
    },
    modelsUsed: report.summary.modelsUsed,
    redactionBreakdown: report.summary.redactionBreakdown,
    reportIntegritySha256: report.integritySha256,
  };
  assertPrivacySafePayload(payload);
  return payload;
}
