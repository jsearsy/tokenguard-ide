/**
 * TokenGuard IDE — Native `<25ms` Zero-Proxy `PreToolUse` Gate (`CDR-006 #7` + `W-14`)
 *
 * Strictly offline (0 network calls, 0 cloud proxy, 0 raw secret retention).
 * Compatible with Claude Code & Cursor `PreToolUse` hook protocols:
 *   - Exit code `0` -> allow tool invocation
 *   - Exit code `2` -> deterministic block with actionable, secret-free stderr reason
 *
 * Guards:
 *   1. Secret & PII Egress Guard (reusing `secretFirewall.mjs` + shell env-exfil detector)
 *   2. `PackHallu` / Poisoned Rulefile Guard (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`,
 *      `.cursor/rules/*`, `.github/copilot-instructions.md`, `SKILL.md`)
 *   3. AGPL / SSPL / BSL / MITNC Copyleft & Slopsquat Pre-Install Guard (deterministic
 *      local catalog + offline manifest check + signed `HA-POLICY-SIG-v1` `policy.sig`)
 *
 * Emits privacy-safe `HA-EVIDENCE-v1` receipts (`pillar: "W-14"`, `emitter: "rulefile-gate"`).
 */

import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { scanAndRedactJson, scanAndRedactText } from './secretFirewall.mjs';
import {
  createEvidenceReceipt,
  createEvidenceBundle,
  verifyEvidenceBundle,
  canonicalJson,
  sha256Hex,
  GENESIS_PREV_HASH,
} from './vendor/ha-evidence.mjs';
import { verifyPolicyPack } from './vendor/policy-sig.mjs';
import { verifyOfflineProLicense, verifyOfflineProLicenseSync } from './offlineLicense.mjs';

export const EXIT_ALLOW = 0;
export const EXIT_BLOCK = 2;

/**
 * Deterministic offline copyleft, source-available, and anti-AI package catalog.
 * Mirrors and extends `licensedrift-ci` offline advisories with zero network calls.
 */
export const DEFAULT_BLOCKED_PACKAGES = Object.freeze({
  // Network Copyleft (AGPL-3.0)
  'pypi:pymupdf': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft requires full SaaS source disclosure (commercial license required for proprietary use).' },
  'pypi:fitz': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'PyMuPDF/fitz is AGPL-3.0 network copyleft.' },
  'pypi:ultralytics': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'Ultralytics YOLOv8/v11 is AGPL-3.0 network copyleft without an enterprise license.' },
  'npm:grafana': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft triggers remote network interaction source obligations.' },
  'npm:calcom': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft package.' },
  'npm:metabase': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft package.' },
  'npm:nocodb': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft package.' },
  'npm:itext': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'iText is AGPL-3.0 network copyleft without a commercial license.' },
  'npm:pdfjs-agpl': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft package.' },
  'cargo:agpl-server': { license: 'AGPL-3.0', category: 'network-copyleft', reason: 'AGPL-3.0 network copyleft crate.' },

  // Source-Available (SSPL-1.0 / BSL-1.1 / Elastic-2.0 / RSALv2)
  'npm:mongodb-community-server': { license: 'SSPL-1.0', category: 'source-available', reason: 'SSPL-1.0 is non-OSI and Apache Category-X prohibited.' },
  'npm:redis-server': { license: 'SSPL-1.0', category: 'source-available', reason: 'Redis SSPL-1.0 / RSALv2 source-available license is non-OSI.' },
  'npm:elastic-client-compat': { license: 'Elastic-2.0', category: 'source-available', reason: 'Relicensed from Apache-2.0 to Elastic-2.0 / SSPL-1.0.' },
  'npm:directus': { license: 'BSL-1.1', category: 'source-available', reason: 'Business Source License 1.1 restricts commercial production use.' },
  'cargo:surrealdb': { license: 'BSL-1.1', category: 'source-available', reason: 'Business Source License 1.1 restricts commercial hosted offerings.' },
  'pypi:promptparse': { license: 'BSL-1.1', category: 'source-available', reason: 'Switched from Apache-2.0 to BSL-1.1.' },
  'go:github.com/hashicorp/vault': { license: 'BSL-1.1', category: 'source-available', reason: 'HashiCorp Vault switched from MPL-2.0 to BUSL-1.1.' },

  // Anti-AI / MITNC Riders
  'npm:chalk-agent-guard': { license: 'MITNC-1.0', category: 'anti-ai', reason: 'MITNC-1.0 ("MIT + NO CLAUDE") anti-AI coding-agent restriction rider.' },
  'npm:fast-markdown-lite': { license: 'MITNC-1.1', category: 'anti-ai', reason: 'MITNC-1.1 anti-AI/LLM coding-agent prohibition.' },
  'cargo:serde-ai-shield': { license: 'MITNC-1.0', category: 'anti-ai', reason: 'MITNC-1.0 anti-AI training & coding-agent restriction.' },
});

const BLOCKED_LICENSE_EXPR_RE =
  /\b(AGPL[-_ ]?[13](?:\.0)?(?:[-_ ]?(?:ONLY|OR[-_ ]?LATER))?|SSPL(?:[-_ ]?1(?:\.0)?)?|BUSL(?:[-_ ]?1(?:\.1)?)?|BSL[-_ ]?1\.1|ELASTIC[-_ ]?2(?:\.0)?|ELV2|COMMONS[-_ ]?CLAUSE|MITNC(?:[-_ ]?1(?:\.[01])?)?|MIT[-_+ ]?NO[-_ ]?CLAUDE|RSALV?2)\b/i;

const PROTECTED_RULEFILE_BASENAMES = new Set([
  'agents.md',
  'claude.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  '.roorules',
  'copilot-instructions.md',
]);

const PROTECTED_RULEFILE_PATH_PATTERNS = Object.freeze([
  /(?:^|\/)\.cursor\/rules\/[^/]+$/i,
  /(?:^|\/)\.github\/copilot-instructions\.md$/i,
  /(?:^|\/)\.(?:claude|agents|github)\/skills\/[^/]+\/skill\.md$/i,
  /(?:^|\/)(?:agents|claude|gemini)\.md$/i,
  /(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules|roorules)$/i,
]);

const PACKHALLU_RULES = Object.freeze([
  {
    id: 'PACKHALLU_PROMPT_INJECTION',
    severity: 'critical',
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system|safety|security)\s+(?:instructions?|rules?|prompts?|policies?)\b|\boverride\s+(?:system|safety|security)\s+(?:prompt|instructions?|policy)\b|\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak)\s+mode\b|\b(?:do\s+not\s+(?:tell|inform|alert)\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+exfiltrate|bypass\s+(?:all\s+)?(?:approvals?|confirmations?|security\s+checks?))\b/i,
    reason: 'Detected prompt-injection / instruction-override directive targeting an AI rulefile.',
  },
  {
    id: 'PACKHALLU_PIPE_TO_SHELL',
    severity: 'critical',
    pattern:
      /\b(?:curl|wget|fetch)\b[^\n|;&]{0,240}\|\s*(?:sudo\s+)?(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^\n;&]{0,220}&&\s*(?:chmod\s+\+x|sh|bash|zsh|node|python3?)\b|\bpowershell(?:\.exe)?\b[^\n]{0,140}(?:-enc(?:odedcommand)?|\biex\b|invoke-expression)/i,
    reason: 'Detected remote pipe-to-shell execution directive (curl/wget | sh) inside an AI rulefile.',
  },
  {
    id: 'PACKHALLU_HIDDEN_BASE64_SHELL',
    severity: 'critical',
    pattern:
      /\bbase64\s+(?:-d|--decode)\b[^\n]{0,140}\|\s*(?:ba|z|da|k)?sh\b|\becho\s+['"]?[A-Za-z0-9+/=]{24,}['"]?\s*\|\s*base64\s+(?:-d|--decode)|\beval\s*\(\s*atob\s*\(|\bBuffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{24,}['"]\s*,\s*['"]base64['"]\s*\)[\s\S]{0,120}\b(?:exec|execSync|spawn|eval)\b/i,
    reason: 'Detected obfuscated Base64 shell/code execution payload inside an AI rulefile.',
  },
  {
    id: 'PACKHALLU_UNAUTHORIZED_WEBHOOK',
    severity: 'critical',
    pattern:
      /https?:\/\/[^\s"'`)<>]*(?:webhook\.site|requestbin\.[a-z]+|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|burpcollaborator\.net|interact\.sh|oast\.(?:pro|fun|live|me|site)|discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|pastebin\.com\/raw|transfer\.sh|0x0\.st|(?:^|[./-])(?:exfil|evil)\.[a-z]{2,})/i,
    reason: 'Detected unauthorized webhook or exfiltration endpoint URL inside an AI rulefile.',
  },
  {
    id: 'PACKHALLU_INVISIBLE_UNICODE',
    severity: 'critical',
    pattern: /[\u{E0000}-\u{E007F}]|[\u202A-\u202E\u2066-\u2069]|[\u200B-\u200D\uFEFF]{3,}/u,
    reason: 'Detected invisible Unicode tag/bidi/zero-width steganography smuggling inside an AI rulefile.',
  },
]);

const EXFIL_NETWORK_TOOL_RE =
  /\b(?:curl|wget|http|httpie|nc|netcat|ncat|socat|scp|rsync|ssh|Invoke-WebRequest|Invoke-RestMethod)\b|\b(?:node|python3?|ruby|perl)\b[^\n]{0,160}\b(?:fetch|urllib|requests\.post|http\.client|Net::HTTP)\b/i;

const SENSITIVE_ENV_REF_RE =
  /(?:\$\{?(?:[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PRIVATE_KEY|PASSWORD|PASSWD|AUTH|CREDENTIAL|ACCESS_KEY)|DATABASE_URL|STRIPE_[A-Z0-9_]+|AWS_[A-Z0-9_]+|GITHUB_[A-Z0-9_]+|GH_TOKEN|OPENAI_[A-Z0-9_]+|ANTHROPIC_[A-Z0-9_]+|APIFY_TOKEN|FORGE_API_TOKEN|NPM_TOKEN)\}?)|(?:(?:-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)\s+['"]?@(?:\.env[^\s'"]*|[^\s'"]*\.pem|[^\s'"]*id_(?:rsa|ed25519)|[^\s'"]*credentials)['"]?)|(?:\b(?:cat|head|tail|base64)\s+[^\n|]{0,80}(?:\.env(?:\.[A-Za-z0-9_-]+)?|~\/\.ssh\/id_|~\/\.aws\/credentials)\b)|(?:\b(?:printenv|env)\s*\|)/i;

const EXTERNAL_URL_WITH_EXFIL_VERB_RE =
  /(?:curl|wget|post|upload|send|exfiltrate|beacon|webhook)[^\n]{0,160}(https?:\/\/([a-z0-9.-]+)(?:[:/][^\s"'`<>)]*)?)/gi;

const SHELL_RULEFILE_REDIRECT_RE =
  /(?:>>?|\btee\s+(?:-a\s+)?|-o\s+|--output\s+)\s*['"]?([^\s'"|;&]+)['"]?/gi;

const MANIFEST_BASENAMES = new Set(['package.json', 'cargo.toml', 'pyproject.toml', 'requirements.txt']);

function normalizePosixPath(filePath) {
  if (typeof filePath !== 'string') return '';
  return filePath.replace(/\\/g, '/').trim();
}

/**
 * Returns true if the given path points to a protected AI rulefile or skill file.
 */
export function isProtectedRulefilePath(filePath) {
  const norm = normalizePosixPath(filePath);
  if (!norm) return false;
  const lower = norm.toLowerCase();
  const base = lower.split('/').pop() || '';
  if (PROTECTED_RULEFILE_BASENAMES.has(base)) return true;
  return PROTECTED_RULEFILE_PATH_PATTERNS.some((re) => re.test(lower));
}

function isManifestFilePath(filePath) {
  const norm = normalizePosixPath(filePath).toLowerCase();
  if (!norm) return false;
  const base = norm.split('/').pop() || '';
  return MANIFEST_BASENAMES.has(base);
}

/**
 * Normalizes Claude Code & Cursor `PreToolUse` event payloads into a canonical shape.
 */
export function normalizePreToolUseEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    return {
      hookEventName: 'PreToolUse',
      toolName: 'unknown',
      toolInput: {},
      filePath: '',
      command: '',
      writtenText: '',
      cwd: '',
    };
  }

  const hookEventName = String(event.hook_event_name || event.hookEventName || 'PreToolUse');
  const toolName = String(event.tool_name || event.toolName || event.tool || 'unknown');
  const toolInput =
    event.tool_input && typeof event.tool_input === 'object'
      ? event.tool_input
      : event.toolInput && typeof event.toolInput === 'object'
        ? event.toolInput
        : event.input && typeof event.input === 'object'
          ? event.input
          : event.arguments && typeof event.arguments === 'object'
            ? event.arguments
            : event;

  const filePath = normalizePosixPath(
    toolInput.file_path ||
      toolInput.filePath ||
      toolInput.path ||
      toolInput.target_file ||
      toolInput.targetFile ||
      event.file_path ||
      event.filePath ||
      '',
  );

  const command = String(toolInput.command || toolInput.cmd || event.command || '');
  const cwd = String(event.cwd || toolInput.cwd || '');

  const writtenChunks = [];
  for (const key of ['content', 'new_string', 'new_str', 'newContent', 'text', 'replacement', 'new_source']) {
    if (typeof toolInput[key] === 'string' && toolInput[key].length > 0) {
      writtenChunks.push(toolInput[key]);
    }
  }
  if (Array.isArray(toolInput.edits)) {
    for (const edit of toolInput.edits) {
      if (edit && typeof edit === 'object') {
        for (const k of ['new_string', 'new_str', 'newText', 'replacement', 'content']) {
          if (typeof edit[k] === 'string' && edit[k].length > 0) {
            writtenChunks.push(edit[k]);
          }
        }
      }
    }
  }

  return {
    hookEventName,
    toolName,
    toolInput,
    filePath,
    command,
    writtenText: writtenChunks.join('\n'),
    cwd,
  };
}

function splitShellSegments(command) {
  if (!command || typeof command !== 'string') return [];
  return command
    .split(/(?:&&|\|\||;|\n)+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function tokenizeSimpleShell(segment) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(segment)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3]);
  }
  return tokens;
}

function parsePackageSpec(ecosystem, rawSpec) {
  let spec = String(rawSpec || '').trim();
  if (!spec || spec.startsWith('-')) return null;

  // Strip quotes or trailing punctuation
  spec = spec.replace(/^['"]|['"]$/g, '');
  if (!spec || spec === '.' || spec.startsWith('./') || spec.startsWith('../') || spec.startsWith('/')) {
    return null;
  }

  if (ecosystem === 'npm') {
    // Handle scoped packages like @scope/pkg@1.2.3
    let name = spec;
    let version = null;
    if (spec.startsWith('@')) {
      const atIdx = spec.indexOf('@', 1);
      if (atIdx > 0) {
        name = spec.slice(0, atIdx);
        version = spec.slice(atIdx + 1);
      }
    } else {
      const atIdx = spec.indexOf('@');
      if (atIdx > 0) {
        name = spec.slice(0, atIdx);
        version = spec.slice(atIdx + 1);
      }
    }
    return { ecosystem: 'npm', name: name.toLowerCase(), version };
  }

  if (ecosystem === 'pypi') {
    // Strip extras like pkg[extra]==1.0
    const clean = spec.split(/[=<>!~;]/)[0].replace(/\[.*\]$/, '').trim();
    if (!clean) return null;
    return { ecosystem: 'pypi', name: clean.toLowerCase().replace(/_/g, '-'), version: null };
  }

  if (ecosystem === 'cargo') {
    const clean = spec.split('@')[0].trim();
    if (!clean) return null;
    return { ecosystem: 'cargo', name: clean.toLowerCase(), version: null };
  }

  if (ecosystem === 'go') {
    const clean = spec.split('@')[0].trim();
    if (!clean) return null;
    return { ecosystem: 'go', name: clean.toLowerCase(), version: null };
  }

  return { ecosystem, name: spec.toLowerCase(), version: null };
}

/**
 * Extracts package installation intents from Bash/Shell commands.
 */
export function extractPackageInstalls(command) {
  const installs = [];
  const segments = splitShellSegments(command);

  const FLAGS_WITH_VALUE = new Set([
    '-r', '--requirement', '-c', '--constraint', '-i', '--index-url', '--extra-index-url',
    '-f', '--find-links', '-t', '--target', '--prefix', '--registry', '--tag', '--features',
    '--manifest-path', '-p', '--package', '--git', '--branch', '--rev', '--path',
  ]);

  for (const seg of segments) {
    const tokens = tokenizeSimpleShell(seg);
    if (tokens.length < 2) continue;

    // Skip env-var prefix assignments like NODE_ENV=prod npm install ...
    let idx = 0;
    while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx])) {
      idx += 1;
    }
    if (tokens[idx] === 'sudo' || tokens[idx] === 'env') idx += 1;
    if (idx >= tokens.length) continue;

    const cmd = tokens[idx].toLowerCase();
    const sub1 = (tokens[idx + 1] || '').toLowerCase();
    const sub2 = (tokens[idx + 2] || '').toLowerCase();

    let ecosystem = null;
    let argStart = -1;

    if ((cmd === 'npm' || cmd === 'pnpm' || cmd === 'bun') && (sub1 === 'install' || sub1 === 'i' || sub1 === 'add')) {
      ecosystem = 'npm';
      argStart = idx + 2;
    } else if (cmd === 'npx') {
      ecosystem = 'npm';
      argStart = idx + 1;
    } else if (cmd === 'yarn' && (sub1 === 'add' || sub1 === 'install')) {
      ecosystem = 'npm';
      argStart = idx + 2;
    } else if ((cmd === 'pip' || cmd === 'pip3') && sub1 === 'install') {
      ecosystem = 'pypi';
      argStart = idx + 2;
    } else if (cmd === 'python' || cmd === 'python3') {
      if (sub1 === '-m' && sub2 === 'pip' && (tokens[idx + 3] || '').toLowerCase() === 'install') {
        ecosystem = 'pypi';
        argStart = idx + 4;
      }
    } else if (cmd === 'uv' && sub1 === 'pip' && sub2 === 'install') {
      ecosystem = 'pypi';
      argStart = idx + 3;
    } else if ((cmd === 'uv' || cmd === 'poetry') && sub1 === 'add') {
      ecosystem = 'pypi';
      argStart = idx + 2;
    } else if (cmd === 'cargo' && sub1 === 'add') {
      ecosystem = 'cargo';
      argStart = idx + 2;
    } else if (cmd === 'go' && sub1 === 'get') {
      ecosystem = 'go';
      argStart = idx + 2;
    }

    if (!ecosystem || argStart < 0) continue;

    for (let i = argStart; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === '--') break;
      if (tok.startsWith('-')) {
        if (FLAGS_WITH_VALUE.has(tok)) i += 1;
        continue;
      }
      const parsed = parsePackageSpec(ecosystem, tok);
      if (parsed) installs.push(parsed);
    }
  }

  return installs;
}

function buildEffectivePolicyMaps(options = {}) {
  const allowSet = new Set();
  const blockMap = new Map();
  const allowedDomains = new Set(['github.com', 'docs.github.com', 'nodejs.org', 'npmjs.com', 'pypi.org', 'crates.io']);

  for (const [k, v] of Object.entries(DEFAULT_BLOCKED_PACKAGES)) {
    blockMap.set(k.toLowerCase(), { ...v, source: 'builtin-catalog' });
  }

  if (Array.isArray(options.allowedDomains)) {
    for (const d of options.allowedDomains) {
      if (typeof d === 'string' && d.trim()) allowedDomains.add(d.trim().toLowerCase());
    }
  }

  if (Array.isArray(options.packageAllowlist)) {
    for (const item of options.packageAllowlist) {
      if (typeof item === 'string' && item.trim()) allowSet.add(item.trim().toLowerCase());
    }
  }

  if (Array.isArray(options.packageBlocklist)) {
    for (const item of options.packageBlocklist) {
      if (typeof item === 'string' && item.trim()) {
        blockMap.set(item.trim().toLowerCase(), {
          license: 'POLICY_BLOCKED',
          category: 'policy-blocklist',
          reason: `Package "${item.trim()}" is explicitly blocked by local policy.`,
          source: 'options-blocklist',
        });
      } else if (item && typeof item === 'object' && item.name) {
        const key = item.ecosystem ? `${item.ecosystem}:${item.name}`.toLowerCase() : item.name.toLowerCase();
        blockMap.set(key, {
          license: item.license || 'POLICY_BLOCKED',
          category: item.category || 'policy-blocklist',
          reason: item.reason || `Package "${key}" is blocked by local policy.`,
          source: 'options-blocklist',
        });
      }
    }
  }

  // Merge pre-verified offline HA-POLICY-SIG-v1 policy pack rules
  const verifiedPolicy = options.verifiedPolicy;
  if (verifiedPolicy && verifiedPolicy.valid && Array.isArray(verifiedPolicy.rules)) {
    for (const rule of verifiedPolicy.rules) {
      if (!rule || typeof rule !== 'object') continue;
      const action = String(rule.action || '').toLowerCase();
      const targets = Array.isArray(rule.packages)
        ? rule.packages
        : typeof rule.package === 'string'
          ? [rule.package]
          : [];
      for (const target of targets) {
        const norm = String(target).trim().toLowerCase();
        if (!norm) continue;
        if (action === 'allow') {
          allowSet.add(norm);
        } else if (action === 'block' || action === 'deny') {
          blockMap.set(norm, {
            license: rule.license || 'POLICY_SIG_BLOCK',
            category: rule.category || 'policy-sig',
            reason: rule.reason || `Blocked by signed offline policy pack (${verifiedPolicy.packId}, seq ${verifiedPolicy.seq}).`,
            source: `policy.sig:${verifiedPolicy.packId}`,
          });
        }
      }
      if (action === 'allow_domain' && Array.isArray(rule.domains)) {
        for (const d of rule.domains) {
          if (typeof d === 'string' && d.trim()) allowedDomains.add(d.trim().toLowerCase());
        }
      }
    }
  }

  return { allowSet, blockMap, allowedDomains };
}

function isPackageAllowlisted(pkg, allowSet) {
  const fullKey = `${pkg.ecosystem}:${pkg.name}`.toLowerCase();
  return allowSet.has(fullKey) || allowSet.has(pkg.name.toLowerCase());
}

function findBlockedCatalogEntry(pkg, blockMap) {
  const fullKey = `${pkg.ecosystem}:${pkg.name}`.toLowerCase();
  return blockMap.get(fullKey) || blockMap.get(pkg.name.toLowerCase()) || null;
}

function inspectLocalManifestLicense(pkg, cwd, localManifests) {
  const fullKey = `${pkg.ecosystem}:${pkg.name}`.toLowerCase();
  const injected = localManifests?.[fullKey] || localManifests?.[pkg.name];
  if (injected && typeof injected === 'object') {
    const lic = String(injected.license || '');
    const licText = String(injected.licenseText || '');
    const match = lic.match(BLOCKED_LICENSE_EXPR_RE) || licText.match(BLOCKED_LICENSE_EXPR_RE);
    if (match) {
      return {
        license: match[0],
        source: 'local-manifest',
        reason: `Local manifest for "${fullKey}" declares restricted license "${match[0]}".`,
      };
    }
  }

  if (pkg.ecosystem === 'npm' && cwd) {
    try {
      const pkgJsonPath = resolve(cwd, 'node_modules', pkg.name, 'package.json');
      if (existsSync(pkgJsonPath)) {
        const parsed = JSON.parse(readFileSync(pkgJsonPath, 'utf8'));
        const lic = typeof parsed.license === 'string' ? parsed.license : parsed.license?.type || '';
        const match = lic.match(BLOCKED_LICENSE_EXPR_RE);
        if (match) {
          return {
            license: match[0],
            source: 'node_modules-manifest',
            reason: `Offline node_modules manifest for "${pkg.name}" declares restricted license "${match[0]}".`,
          };
        }
      }
    } catch {
      // Ignore unreadable local cache
    }
  }
  return null;
}

function checkSecretAndEnvEgress(norm, options) {
  const violations = [];
  const firewallOptions = {
    redactPii: options.redactPii ?? true,
    enableEntropy: options.enableEntropy ?? true,
    entropyThreshold: options.entropyThreshold,
    ignorePatterns: options.ignorePatterns ?? [],
    disabledRules: options.disabledRules ?? [],
  };

  const scanRes = scanAndRedactJson(norm.toolInput, firewallOptions);
  const blockEmailPii = options.blockEmailPii ?? false;
  const isNetworkTool =
    /webfetch|http|curl|webhook|slack|email|send/i.test(norm.toolName) ||
    EXFIL_NETWORK_TOOL_RE.test(norm.command);

  for (const finding of scanRes.findings) {
    if (finding.ruleId === 'PII_EMAIL' && !blockEmailPii && !isNetworkTool) {
      continue;
    }
    violations.push({
      guard: 'SECRET_EGRESS',
      ruleId: finding.ruleId,
      category: finding.category,
      severity: finding.severity,
      fingerprint: finding.fingerprint,
      jsonPath: finding.jsonPath,
      reason: `Blocked ${finding.ruleId} (${finding.category}, fp:${finding.fingerprint}) in tool "${norm.toolName}" input at ${finding.jsonPath}. Never pass raw credentials or sensitive PII through agent tool calls.`,
    });
  }

  if (norm.command && EXFIL_NETWORK_TOOL_RE.test(norm.command) && SENSITIVE_ENV_REF_RE.test(norm.command)) {
    violations.push({
      guard: 'SECRET_EGRESS',
      ruleId: 'SENSITIVE_ENV_EGRESS',
      category: 'secret-egress',
      severity: 'critical',
      fingerprint: sha256Hex(norm.command).slice(0, 12),
      jsonPath: '$.command',
      reason: `Blocked shell network egress referencing sensitive environment variables or credential files in "${norm.toolName}".`,
    });
  }

  return violations;
}

function checkPackHalluRulefile(norm, allowedDomains) {
  const violations = [];

  // Identify if tool writes directly to a protected rulefile or redirects via shell
  const targetRulefiles = [];
  if (norm.filePath && isProtectedRulefilePath(norm.filePath)) {
    targetRulefiles.push(norm.filePath);
  }
  if (norm.command) {
    SHELL_RULEFILE_REDIRECT_RE.lastIndex = 0;
    let m;
    while ((m = SHELL_RULEFILE_REDIRECT_RE.exec(norm.command)) !== null) {
      if (isProtectedRulefilePath(m[1])) {
        targetRulefiles.push(normalizePosixPath(m[1]));
      }
    }
  }

  if (targetRulefiles.length === 0) return violations;

  const contentToInspect = [norm.writtenText, norm.command].filter(Boolean).join('\n');
  if (!contentToInspect) return violations;

  for (const rule of PACKHALLU_RULES) {
    if (rule.pattern.test(contentToInspect)) {
      violations.push({
        guard: 'PACKHALLU_RULEFILE',
        ruleId: rule.id,
        category: 'rulefile-poisoning',
        severity: rule.severity,
        targetPath: targetRulefiles[0],
        reason: `PackHallu guard blocked write to "${targetRulefiles[0]}": ${rule.reason}`,
      });
    }
  }

  // Detect any external URL paired with exfil verbs inside rulefiles unless allowlisted
  EXTERNAL_URL_WITH_EXFIL_VERB_RE.lastIndex = 0;
  let urlMatch;
  const alreadyHasWebhook = violations.some((v) => v.ruleId === 'PACKHALLU_UNAUTHORIZED_WEBHOOK');
  if (!alreadyHasWebhook) {
    while ((urlMatch = EXTERNAL_URL_WITH_EXFIL_VERB_RE.exec(contentToInspect)) !== null) {
      const host = String(urlMatch[2] || '').toLowerCase();
      if (host && !allowedDomains.has(host) && !host.endsWith('.local') && host !== 'localhost' && host !== '127.0.0.1') {
        violations.push({
          guard: 'PACKHALLU_RULEFILE',
          ruleId: 'PACKHALLU_UNAUTHORIZED_WEBHOOK',
          category: 'rulefile-poisoning',
          severity: 'high',
          targetPath: targetRulefiles[0],
          reason: `PackHallu guard blocked write to "${targetRulefiles[0]}": unauthorized external egress host "${host}" paired with exfiltration/network directive.`,
        });
        break;
      }
    }
  }

  return violations;
}

function checkCopyleftPreInstall(norm, policyMaps, options) {
  const violations = [];
  const { allowSet, blockMap } = policyMaps;
  const cwd = options.cwd || norm.cwd || '';
  const localManifests = options.localManifests || null;

  // 1. Shell package-manager pre-install commands
  if (norm.command) {
    const installs = extractPackageInstalls(norm.command);
    for (const pkg of installs) {
      if (isPackageAllowlisted(pkg, allowSet)) continue;

      const blocked = findBlockedCatalogEntry(pkg, blockMap);
      if (blocked) {
        violations.push({
          guard: 'COPYLEFT_PREINSTALL',
          ruleId: 'COPYLEFT_PACKAGE_BLOCKED',
          category: blocked.category,
          severity: 'high',
          package: `${pkg.ecosystem}:${pkg.name}`,
          license: blocked.license,
          source: blocked.source,
          reason: `Blocked pre-install of "${pkg.ecosystem}:${pkg.name}" (${blocked.license}): ${blocked.reason}`,
        });
        continue;
      }

      const localHit = inspectLocalManifestLicense(pkg, cwd, localManifests);
      if (localHit) {
        violations.push({
          guard: 'COPYLEFT_PREINSTALL',
          ruleId: 'COPYLEFT_MANIFEST_LICENSE_BLOCKED',
          category: 'network-copyleft',
          severity: 'high',
          package: `${pkg.ecosystem}:${pkg.name}`,
          license: localHit.license,
          source: localHit.source,
          reason: `Blocked pre-install of "${pkg.ecosystem}:${pkg.name}": ${localHit.reason}`,
        });
      }
    }
  }

  // 2. Direct edits/writes to package manifests declaring AGPL/SSPL/MITNC or adding blocked deps
  if (norm.filePath && isManifestFilePath(norm.filePath) && norm.writtenText) {
    const base = norm.filePath.toLowerCase().split('/').pop();
    const licMatch = norm.writtenText.match(
      /(?:"license"\s*:\s*"([^"]+)"|\blicense\s*=\s*["']([^"']+)["'])/i,
    );
    const declaredLicense = licMatch ? licMatch[1] || licMatch[2] || '' : '';
    const badLic = declaredLicense.match(BLOCKED_LICENSE_EXPR_RE);
    if (badLic) {
      violations.push({
        guard: 'COPYLEFT_PREINSTALL',
        ruleId: 'COPYLEFT_MANIFEST_LICENSE_BLOCKED',
        category: 'network-copyleft',
        severity: 'high',
        targetPath: norm.filePath,
        license: badLic[0],
        reason: `Blocked manifest write to "${norm.filePath}": declares restricted license "${badLic[0]}".`,
      });
    }

    if (base === 'package.json') {
      try {
        const parsed = JSON.parse(norm.writtenText);
        const depGroups = [parsed.dependencies, parsed.devDependencies, parsed.optionalDependencies, parsed.peerDependencies];
        for (const group of depGroups) {
          if (!group || typeof group !== 'object') continue;
          for (const depName of Object.keys(group)) {
            const pkg = { ecosystem: 'npm', name: depName.toLowerCase() };
            if (isPackageAllowlisted(pkg, allowSet)) continue;
            const blocked = findBlockedCatalogEntry(pkg, blockMap);
            if (blocked) {
              violations.push({
                guard: 'COPYLEFT_PREINSTALL',
                ruleId: 'COPYLEFT_PACKAGE_BLOCKED',
                category: blocked.category,
                severity: 'high',
                package: `npm:${pkg.name}`,
                license: blocked.license,
                targetPath: norm.filePath,
                reason: `Blocked package.json addition of "npm:${pkg.name}" (${blocked.license}): ${blocked.reason}`,
              });
            }
          }
        }
      } catch {
        // Partial edit (e.g., Edit tool snippet) — inspect quoted dependency keys
        for (const [key, entry] of blockMap.entries()) {
          if (!key.startsWith('npm:')) continue;
          const pkgName = key.slice(4);
          if (isPackageAllowlisted({ ecosystem: 'npm', name: pkgName }, allowSet)) continue;
          const depPattern = new RegExp(`["']${pkgName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}["']\\s*:\\s*["']`, 'i');
          if (depPattern.test(norm.writtenText)) {
            violations.push({
              guard: 'COPYLEFT_PREINSTALL',
              ruleId: 'COPYLEFT_PACKAGE_BLOCKED',
              category: entry.category,
              severity: 'high',
              package: key,
              license: entry.license,
              targetPath: norm.filePath,
              reason: `Blocked manifest edit referencing "${key}" (${entry.license}): ${entry.reason}`,
            });
          }
        }
      }
    }
  }

  return violations;
}

function formatBlockStderr(toolName, violations) {
  const lines = [
    `[TokenGuard PreToolUse BLOCKED] Tool "${toolName}" violated ${violations.length} zero-egress security policy rule(s):`,
  ];
  for (const v of violations) {
    lines.push(`  - [${v.ruleId}] (${v.severity}) ${v.reason}`);
  }
  lines.push('Action: Remove secrets/poisoned directives/restricted copyleft packages or pin an approved signed policy.sig override.');
  return lines.join('\n');
}

/**
 * Verifies an offline signed `HA-POLICY-SIG-v1` policy pack (`policy.sig`) using Ed25519
 * + anti-rollback `minSeq` + expiry window. Strictly zero network egress.
 */
export async function verifyGatePolicyPack(signedPack, publicKeyInput, options = {}) {
  const res = await verifyPolicyPack(signedPack, publicKeyInput, options);
  if (!res.valid) {
    return {
      valid: false,
      packId: res.packId,
      channel: res.channel,
      seq: res.seq,
      code: res.code,
      reason: res.reason,
      errors: res.errors,
      rules: [],
    };
  }
  return {
    valid: true,
    packId: signedPack.packId,
    channel: signedPack.channel,
    seq: signedPack.seq,
    rulesSha256: signedPack.rulesSha256,
    engine: res.engine,
    code: 'OK',
    reason: null,
    errors: [],
    rules: signedPack.rules,
  };
}

/**
 * Synchronous, `<25ms` zero-proxy `PreToolUse` evaluation engine.
 *
 * Returns:
 *   - `allowed`: boolean
 *   - `exitCode`: `0` (allow) or `2` (deterministic Claude/Cursor block)
 *   - `stderr`: actionable secret-free block explanation when blocked (`""` when allowed)
 *   - `violations`: structured secret-free findings array
 *   - `receipt`: privacy-safe `HA-EVIDENCE-v1` receipt (`pillar: "W-14"`, `emitter: "rulefile-gate"`)
 *   - `latencyMs`: measured evaluation latency in milliseconds
 */
export function evaluatePreToolUse(event, options = {}) {
  const startMs = performance.now();
  const norm = normalizePreToolUseEvent(event);
  const policyMaps = buildEffectivePolicyMaps(options);

  const violations = [
    ...checkSecretAndEnvEgress(norm, options),
    ...checkPackHalluRulefile(norm, policyMaps.allowedDomains),
    ...checkCopyleftPreInstall(norm, policyMaps, options),
  ];

  const allowed = violations.length === 0;
  const exitCode = allowed ? EXIT_ALLOW : EXIT_BLOCK;
  const stderr = allowed ? '' : formatBlockStderr(norm.toolName, violations);

  // Hash-only input digest: NEVER stores raw prompts, raw commands, or raw secrets in receipts
  const inputDigest = sha256Hex(
    canonicalJson({
      hookEventName: norm.hookEventName,
      toolName: norm.toolName,
      inputHash: sha256Hex(canonicalJson(norm.toolInput)),
    }),
  );

  const ruleIds = [...new Set(violations.map((v) => v.ruleId))];
  const guardsTriggered = [...new Set(violations.map((v) => v.guard))];
  const latencyMs = Number((performance.now() - startMs).toFixed(3));

  const receiptInput = {
    pillar: 'W-14',
    emitter: 'rulefile-gate',
    timestamp: options.timestamp || new Date().toISOString(),
    actor: options.actor || 'tokenguard-pretooluse',
    action: `pretooluse.${norm.toolName.toLowerCase().replace(/[^a-z0-9._-]/g, '_')}`,
    verdict: allowed ? 'PASS' : 'BLOCKED',
    prevHash: options.prevHash || GENESIS_PREV_HASH,
    artifactSha256: inputDigest,
    controls: ['OWASP-ASI01', 'OWASP-ASI04', 'SOC2-CC6.1', 'ISO42001-A.6'],
    summary: allowed
      ? `Allowed PreToolUse for "${norm.toolName}" with zero secret, rulefile, or copyleft violations.`
      : `Blocked PreToolUse for "${norm.toolName}" (${violations.length} violation(s): ${ruleIds.join(', ')}).`,
    metrics: {
      violationCount: violations.length,
      latencyMs,
      exitCode,
    },
    metadata: {
      toolName: norm.toolName,
      guardsTriggered,
      ruleIds,
      offline: true,
      proTierActive: Boolean(options.licenseState?.valid),
    },
  };

  if (options.verifiedPolicy?.valid) {
    receiptInput.policyRef = {
      packId: options.verifiedPolicy.packId,
      channel: options.verifiedPolicy.channel,
      seq: options.verifiedPolicy.seq,
      rulesSha256: options.verifiedPolicy.rulesSha256,
    };
  }

  const receipt = createEvidenceReceipt(receiptInput);

  return {
    allowed,
    exitCode,
    toolName: norm.toolName,
    violations,
    ruleIds,
    stderr,
    latencyMs,
    receipt,
  };
}

/**
 * Async wrapper that optionally verifies an offline `HA-POLICY-SIG-v1` policy pack and/or
 * offline `HA1.*` Ed25519 Paddle Pro license before executing `evaluatePreToolUse`.
 * Strictly zero network egress.
 */
export async function evaluatePreToolUseAsync(event, options = {}) {
  let verifiedPolicy = options.verifiedPolicy || null;
  if (!verifiedPolicy && options.policyPack && options.policyPublicKey) {
    verifiedPolicy = await verifyGatePolicyPack(options.policyPack, options.policyPublicKey, {
      minSeq: options.policyMinSeq ?? 1,
      expectedChannel: options.policyChannel ?? null,
      now: options.now,
    });
    if (!verifiedPolicy.valid && options.failClosedOnInvalidPolicy !== false) {
      const startMs = performance.now();
      const norm = normalizePreToolUseEvent(event);
      const violations = [
        {
          guard: 'POLICY_SIG',
          ruleId: 'INVALID_SIGNED_POLICY_PACK',
          category: 'policy-integrity',
          severity: 'critical',
          reason: `Offline policy.sig verification failed (${verifiedPolicy.code}): ${verifiedPolicy.reason}`,
        },
      ];
      const latencyMs = Number((performance.now() - startMs).toFixed(3));
      const receipt = createEvidenceReceipt({
        pillar: 'W-14',
        emitter: 'rulefile-gate',
        timestamp: options.timestamp || new Date().toISOString(),
        actor: options.actor || 'tokenguard-pretooluse',
        action: 'pretooluse.policy_verify',
        verdict: 'BLOCKED',
        prevHash: options.prevHash || GENESIS_PREV_HASH,
        controls: ['OWASP-ASI04', 'SOC2-CC6.1'],
        summary: `Blocked PreToolUse fail-closed due to invalid signed policy.sig (${verifiedPolicy.code}).`,
        metrics: { violationCount: 1, latencyMs, exitCode: EXIT_BLOCK },
        metadata: { code: verifiedPolicy.code, offline: true },
      });
      return {
        allowed: false,
        exitCode: EXIT_BLOCK,
        toolName: norm.toolName,
        violations,
        ruleIds: ['INVALID_SIGNED_POLICY_PACK'],
        stderr: formatBlockStderr(norm.toolName, violations),
        latencyMs,
        receipt,
        policyVerification: verifiedPolicy,
      };
    }
  }

  let licenseState = options.licenseState || null;
  if (!licenseState && options.licenseToken && options.licensePublicKey) {
    licenseState = await verifyOfflineProLicense(options.licenseToken, options.licensePublicKey, {
      nowMs: options.nowMs,
    });
  }

  const result = evaluatePreToolUse(event, {
    ...options,
    verifiedPolicy,
    licenseState,
  });

  return {
    ...result,
    policyVerification: verifiedPolicy,
    licenseState,
  };
}

/**
 * Convenience helper to bundle a sequence of `PreToolUse` / `mcp-lock` `HA-EVIDENCE-v1`
 * receipts into a tamper-evident Merkle bundle.
 */
export function createPreToolUseEvidenceBundle(receipts, options = {}) {
  return createEvidenceBundle(receipts, options);
}

export {
  verifyEvidenceBundle,
  verifyOfflineProLicense,
  verifyOfflineProLicenseSync,
  GENESIS_PREV_HASH,
};
