import { createHash } from 'node:crypto';

/**
 * Local Prompt-Secret & PII Firewall (100% local, zero external transmission).
 * Detects credentials, private keys, database URLs, .env secrets, PII, and
 * high-entropy unlabelled secrets, replacing them with deterministic placeholders.
 */

export const DEFAULT_ENTROPY_THRESHOLD = 4.2;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REDACTED_MARKER_REGEX = /^\[REDACTED:[A-Z0-9_]+\]$/;

/**
 * Ordered from highest priority to lowest priority.
 * `group` indicates which capture group holds the sensitive span to redact (0 = full match).
 */
export const SECRET_RULES = [
  {
    id: 'PRIVATE_KEY',
    category: 'secret',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    group: 0,
  },
  {
    id: 'DATABASE_URL',
    category: 'secret',
    severity: 'critical',
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^:\s"'`<>]+:[^@\s"'`<>]+@[^\s"'`<>]+/gi,
    group: 0,
  },
  {
    id: 'ANTHROPIC_API_KEY',
    category: 'secret',
    severity: 'critical',
    pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    group: 0,
  },
  {
    id: 'OPENAI_API_KEY',
    category: 'secret',
    severity: 'critical',
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    group: 0,
  },
  {
    id: 'STRIPE_LIVE_KEY',
    category: 'secret',
    severity: 'critical',
    pattern: /\b[sr]k_live_[0-9a-zA-Z]{16,}\b/g,
    group: 0,
  },
  {
    id: 'STRIPE_WEBHOOK_SECRET',
    category: 'secret',
    severity: 'high',
    pattern: /\bwhsec_[0-9a-zA-Z]{24,}\b/g,
    group: 0,
  },
  {
    id: 'AWS_ACCESS_KEY',
    category: 'secret',
    severity: 'critical',
    pattern: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    group: 0,
  },
  {
    id: 'AWS_SECRET_KEY',
    category: 'secret',
    severity: 'critical',
    pattern: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/g,
    group: 1,
  },
  {
    id: 'GITHUB_TOKEN',
    category: 'secret',
    severity: 'critical',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    group: 0,
  },
  {
    id: 'SLACK_TOKEN',
    category: 'secret',
    severity: 'high',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    group: 0,
  },
  {
    id: 'JWT_TOKEN',
    category: 'secret',
    severity: 'high',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    group: 0,
  },
  {
    id: 'ENV_SECRET',
    category: 'secret',
    severity: 'high',
    pattern: /\b[A-Z0-9_]*(?:API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|DB_PASSWORD|DATABASE_PASSWORD|PASSWORD|CLIENT_SECRET|SIGNING_SECRET|WEBHOOK_SECRET|ENCRYPTION_KEY|BEARER_TOKEN)\s*[:=]\s*['"]?([^\s'"#,;]{8,})['"]?/gi,
    group: 1,
  },
  {
    id: 'PII_SSN',
    category: 'pii',
    severity: 'high',
    pattern: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    group: 0,
  },
  {
    id: 'PII_EMAIL',
    category: 'pii',
    severity: 'medium',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    group: 0,
  },
];

/**
 * Compute Shannon entropy in bits per character.
 * @param {string} value
 * @returns {number}
 */
export function shannonEntropy(value) {
  if (!value || value.length === 0) return 0;
  const counts = new Map();
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function hashFingerprint(raw) {
  return createHash('sha256').update(raw).digest('hex').slice(0, 12);
}

function compileIgnoreMatchers(ignorePatterns = []) {
  return ignorePatterns.map((entry) => {
    if (entry instanceof RegExp) return { type: 'regex', value: entry };
    if (typeof entry === 'string' && entry.startsWith('/') && entry.lastIndexOf('/') > 0) {
      const lastSlash = entry.lastIndexOf('/');
      const body = entry.slice(1, lastSlash);
      const flags = entry.slice(lastSlash + 1);
      try {
        return { type: 'regex', value: new RegExp(body, flags) };
      } catch {
        return { type: 'literal', value: entry };
      }
    }
    return { type: 'literal', value: String(entry) };
  });
}

function isAllowlisted(raw, matchers) {
  if (!matchers || matchers.length === 0) return false;
  for (const m of matchers) {
    if (m.type === 'literal' && raw === m.value) return true;
    if (m.type === 'regex') {
      m.value.lastIndex = 0;
      if (m.value.test(raw)) return true;
    }
  }
  return false;
}

function overlapsExisting(start, end, accepted) {
  for (const span of accepted) {
    if (start < span.end && end > span.start) {
      return true;
    }
  }
  return false;
}

function countCharClasses(token) {
  let classes = 0;
  if (/[a-z]/.test(token)) classes += 1;
  if (/[A-Z]/.test(token)) classes += 1;
  if (/[0-9]/.test(token)) classes += 1;
  if (/[+/=_-]/.test(token)) classes += 1;
  return classes;
}

function looksLikeCodeOrPath(text, start, end, token) {
  if (UUID_REGEX.test(token)) return true;
  if (REDACTED_MARKER_REGEX.test(token)) return true;

  // Exclude tokens directly inside URLs or file paths
  const prefix = text.slice(Math.max(0, start - 16), start);
  const suffix = text.slice(end, Math.min(text.length, end + 8));
  if (/https?:\/\/[^\s]*$/i.test(prefix)) return true;
  if (/(?:\/[\w.-]+){2,}$/.test(prefix + token)) return true;
  if (/\[REDACTED:$/i.test(prefix)) return true;
  if (suffix.startsWith('.mjs') || suffix.startsWith('.ts') || suffix.startsWith('.js')) return true;

  // Pure snake_case or ALL_CAPS identifiers with words separated by underscores
  if (/^[a-z]+(?:_[a-z]+){2,}$/.test(token)) return true;
  if (/^[A-Z]+(?:_[A-Z]+){2,}$/.test(token)) return true;

  // Pure camelCase / PascalCase words without digits or special symbols
  if (/^[A-Za-z]+$/.test(token) && !/[0-9+/=_-]/.test(token)) return true;

  // Placeholder examples like your_api_key_here_12345678
  if (/^(?:example|sample|dummy|placeholder|test|fake|mock|changeme)/i.test(token)) return true;

  return false;
}

function isHighEntropySecret(text, start, end, token, threshold) {
  if (token.length < 20) return false;
  if (looksLikeCodeOrPath(text, start, end, token)) return false;

  const entropy = shannonEntropy(token);

  // Pure hex strings: require >= 48 chars (e.g., 256-bit hex secret) so 40-char git SHAs do not false-positive
  if (/^[0-9a-fA-F]+$/.test(token)) {
    return token.length >= 48 && entropy >= 3.6;
  }

  // General unlabelled secret: mixed character classes (at least 3) + high Shannon entropy
  const classes = countCharClasses(token);
  const digitCount = (token.match(/[0-9]/g) || []).length;
  if (classes >= 3 && digitCount >= 2 && entropy >= threshold) {
    return true;
  }

  return false;
}

function computeLineCol(text, offset) {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < offset; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: offset - lastNewline };
}

/**
 * Scan text for secrets and PII and produce deterministic placeholder redactions.
 * Never transmits any data off-device.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {boolean} [options.redactPii=true]
 * @param {boolean} [options.enableEntropy=true]
 * @param {number} [options.entropyThreshold=4.2]
 * @param {Array<string|RegExp>} [options.ignorePatterns=[]]
 * @param {Array<string>} [options.disabledRules=[]]
 * @returns {{ redactedText: string, findings: Array<object>, hasSecrets: boolean, countsByRule: Record<string, number> }}
 */
export function scanAndRedactText(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return { redactedText: text ?? '', findings: [], hasSecrets: false, countsByRule: {} };
  }

  const {
    redactPii = true,
    enableEntropy = true,
    entropyThreshold = DEFAULT_ENTROPY_THRESHOLD,
    ignorePatterns = [],
    disabledRules = [],
  } = options;

  const disabledSet = new Set(disabledRules);
  const allowMatchers = compileIgnoreMatchers(ignorePatterns);
  const accepted = [];

  for (const rule of SECRET_RULES) {
    if (disabledSet.has(rule.id)) continue;
    if (!redactPii && rule.category === 'pii') continue;

    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(text)) !== null) {
      const fullMatch = match[0];
      const rawValue = rule.group > 0 ? match[rule.group] : fullMatch;
      if (!rawValue) continue;

      let start = match.index;
      if (rule.group > 0) {
        const innerOffset = fullMatch.indexOf(rawValue);
        if (innerOffset === -1) continue;
        start += innerOffset;
      }
      const end = start + rawValue.length;

      // Skip already-redacted placeholders
      if (REDACTED_MARKER_REGEX.test(rawValue)) continue;
      if (isAllowlisted(rawValue, allowMatchers)) continue;
      if (overlapsExisting(start, end, accepted)) continue;

      accepted.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        placeholder: `[REDACTED:${rule.id}]`,
        start,
        end,
        length: rawValue.length,
        fingerprint: hashFingerprint(rawValue),
        entropy: Number(shannonEntropy(rawValue).toFixed(3)),
      });
    }
  }

  if (enableEntropy && !disabledSet.has('HIGH_ENTROPY_SECRET')) {
    const tokenRegex = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/=_-])/g;
    let match;
    while ((match = tokenRegex.exec(text)) !== null) {
      const token = match[0];
      const start = match.index;
      const end = start + token.length;

      if (overlapsExisting(start, end, accepted)) continue;
      if (isAllowlisted(token, allowMatchers)) continue;
      if (!isHighEntropySecret(text, start, end, token, entropyThreshold)) continue;

      accepted.push({
        ruleId: 'HIGH_ENTROPY_SECRET',
        category: 'secret',
        severity: 'medium',
        placeholder: '[REDACTED:HIGH_ENTROPY_SECRET]',
        start,
        end,
        length: token.length,
        fingerprint: hashFingerprint(token),
        entropy: Number(shannonEntropy(token).toFixed(3)),
      });
    }
  }

  accepted.sort((a, b) => a.start - b.start);

  let redactedText = '';
  let cursor = 0;
  const countsByRule = {};
  const findings = accepted.map((span) => {
    redactedText += text.slice(cursor, span.start) + span.placeholder;
    cursor = span.end;
    countsByRule[span.ruleId] = (countsByRule[span.ruleId] ?? 0) + 1;
    const pos = computeLineCol(text, span.start);
    return {
      ruleId: span.ruleId,
      category: span.category,
      severity: span.severity,
      placeholder: span.placeholder,
      start: span.start,
      end: span.end,
      line: pos.line,
      column: pos.column,
      length: span.length,
      fingerprint: span.fingerprint,
      entropy: span.entropy,
    };
  });
  redactedText += text.slice(cursor);

  return {
    redactedText,
    findings,
    hasSecrets: findings.length > 0,
    countsByRule,
  };
}

/**
 * Recursively scan and redact all string fields inside a JSON-compatible payload
 * (e.g., OpenAI/Anthropic/OpenRouter request bodies) while preserving structure.
 *
 * @param {any} payload
 * @param {object} [options]
 * @returns {{ redactedPayload: any, findings: Array<object>, hasSecrets: boolean, countsByRule: Record<string, number> }}
 */
export function scanAndRedactJson(payload, options = {}) {
  const allFindings = [];
  const countsByRule = {};

  function walk(node, path) {
    if (typeof node === 'string') {
      const res = scanAndRedactText(node, options);
      for (const f of res.findings) {
        allFindings.push({ ...f, jsonPath: path });
        countsByRule[f.ruleId] = (countsByRule[f.ruleId] ?? 0) + 1;
      }
      return res.redactedText;
    }
    if (Array.isArray(node)) {
      return node.map((item, idx) => walk(item, `${path}[${idx}]`));
    }
    if (node && typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        out[k] = walk(v, path ? `${path}.${k}` : k);
      }
      return out;
    }
    return node;
  }

  const redactedPayload = walk(payload, '$');
  return {
    redactedPayload,
    findings: allFindings,
    hasSecrets: allFindings.length > 0,
    countsByRule,
  };
}
