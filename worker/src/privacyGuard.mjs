/**
 * Strict server-side privacy guard for POST /v1/audit/rollup.
 * Guarantees that TokenGuard's team rollup endpoint NEVER ingests raw source code,
 * prompts, diffs, or credentials — rejecting any non-compliant payload with 422.
 */

const FORBIDDEN_KEYS = new Set([
  'code',
  'source',
  'sourcecode',
  'prompt',
  'prompts',
  'messages',
  'diff',
  'patch',
  'content',
  'body',
  'completion',
  'response',
  'rawsecret',
  'secret',
  'secretvalue',
  'apikey',
  'privatekey',
  'password',
  'snippet',
  'filecontent',
  'files',
]);

const SECRET_PATTERNS = [
  { id: 'PRIVATE_KEY', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: 'OPENAI_API_KEY', re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
  { id: 'ANTHROPIC_API_KEY', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { id: 'STRIPE_LIVE_KEY', re: /\b[sr]k_live_[0-9a-zA-Z]{16,}\b/ },
  { id: 'AWS_ACCESS_KEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'GITHUB_TOKEN', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/ },
  { id: 'SLACK_TOKEN', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { id: 'JWT_TOKEN', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { id: 'DATABASE_URL', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+/i },
];

const CODE_HEURISTIC_PATTERNS = [
  /\bfunction\s+[A-Za-z0-9_$]+\s*\(/,
  /\b(?:import|export)\s+.*\bfrom\s+['"]/,
  /\b(?:const|let|var)\s+[A-Za-z0-9_$]+\s*=/,
  /\bclass\s+[A-Za-z0-9_$]+\s*\{/,
  /\bdef\s+[A-Za-z0-9_]+\s*\(.*\):/,
  /```[\s\S]*```/,
];

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaVersion',
  'orgId',
  'repoHash',
  'period',
  'metrics',
  'modelsUsed',
  'redactionBreakdown',
  'reportIntegritySha256',
]);

/**
 * Validate a team audit rollup payload.
 * @param {any} payload
 * @returns {{ ok: boolean, reason?: string }}
 */
export function validateAuditRollupPayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, reason: 'Payload must be a JSON object' };
  }

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      return { ok: false, reason: `Unexpected field "${key}" rejected by strict zero-code privacy policy` };
    }
  }

  let violation = null;

  function walk(node, path) {
    if (violation) return;

    if (typeof node === 'string') {
      if (node.length > 256) {
        violation = `String at ${path} exceeds 256-char metadata cap (possible raw code or prompt)`;
        return;
      }
      if (node.includes('\n')) {
        violation = `Multi-line string rejected at ${path} (possible raw code or prompt)`;
        return;
      }
      for (const { id, re } of SECRET_PATTERNS) {
        if (re.test(node)) {
          violation = `Secret pattern (${id}) detected at ${path}`;
          return;
        }
      }
      for (const re of CODE_HEURISTIC_PATTERNS) {
        if (re.test(node)) {
          violation = `Source code syntax detected at ${path}`;
          return;
        }
      }
      return;
    }

    if (Array.isArray(node)) {
      if (node.length > 100) {
        violation = `Array at ${path} exceeds metadata size limit`;
        return;
      }
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${path}[${i}]`);
      }
      return;
    }

    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        if (FORBIDDEN_KEYS.has(k.toLowerCase())) {
          violation = `Forbidden field "${k}" rejected at ${path}`;
          return;
        }
        walk(v, `${path}.${k}`);
      }
    }
  }

  walk(payload, '$');
  if (violation) {
    return { ok: false, reason: violation };
  }

  if (!payload.metrics || typeof payload.metrics !== 'object') {
    return { ok: false, reason: 'Missing required "metrics" numeric telemetry object' };
  }

  const requiredNumeric = [
    'requestCount',
    'totalInputTokens',
    'totalCachedInputTokens',
    'totalOutputTokens',
    'totalCostUsd',
  ];
  for (const field of requiredNumeric) {
    if (typeof payload.metrics[field] !== 'number' || !Number.isFinite(payload.metrics[field]) || payload.metrics[field] < 0) {
      return { ok: false, reason: `metrics.${field} must be a non-negative finite number` };
    }
  }

  if (!payload.period || !/^\d{4}-\d{2}(?:-\d{2})?$/.test(String(payload.period))) {
    return { ok: false, reason: 'period must be YYYY-MM or YYYY-MM-DD' };
  }

  if (!payload.repoHash || !/^[a-f0-9]{8,64}$/i.test(String(payload.repoHash))) {
    return { ok: false, reason: 'repoHash must be an anonymized hex hash (8–64 hex chars)' };
  }

  return { ok: true };
}
