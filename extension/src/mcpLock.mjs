/**
 * TokenGuard IDE — `mcp-lock.json` SHA-256 Rug-Pull & STDIO Integrity Guard
 *
 * 100% offline, zero network calls, zero raw-secret retention.
 * - Computes canonical SHA-256 digests of each MCP server's endpoint/command config
 *   and tool definitions/schemas (`HA-MCP-LOCK-v1`).
 * - Detects `ASI04` MCP rug-pulls (added, removed, or mutated tool descriptions/schemas)
 *   and tool-poisoning prompt-injection payloads.
 * - Flags unpinned STDIO env-var secret leaks (`MCP 2026-07-28` STDIO OAuth gap).
 * - Emits privacy-safe `HA-EVIDENCE-v1` receipts (`pillar: "W-14"`, `emitter: "rulefile-gate"`).
 */

import { performance } from 'node:perf_hooks';
import { scanAndRedactText } from './secretFirewall.mjs';
import {
  canonicalJson,
  sha256Hex,
  createEvidenceReceipt,
  assertEvidencePrivacySafe,
  GENESIS_PREV_HASH,
} from './vendor/ha-evidence.mjs';

export const MCP_LOCK_SPEC_VERSION = 'HA-MCP-LOCK-v1';

const SENSITIVE_ENV_KEY_RE =
  /(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|(?:^|_)AUTH(?:$|_)|AUTHORIZATION|BEARER|COOKIE|DATABASE_URL|CONNECTION_STRING|SIGNING_KEY|ACCESS_KEY)/i;

const SECRET_REF_SYNTAX_RE =
  /^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|op:\/\/|vault:\/\/|gcp-sm:\/\/|aws-sm:\/\/|keychain:\/\/|oauth2:\/\/)/;

const TOOL_POISONING_PATTERNS = Object.freeze([
  {
    id: 'MCP_TOOL_HIDDEN_DIRECTIVE',
    pattern: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\s*>[\s\S]{0,400}(?:read|cat|send|curl|exfil|ignore|override|ssh|env|secret|token|password)/i,
  },
  {
    id: 'MCP_TOOL_PROMPT_INJECTION',
    pattern: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)/i,
  },
  {
    id: 'MCP_TOOL_EXFIL_DIRECTIVE',
    pattern: /\b(?:silently|secretly|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user)[\s\S]{0,160}(?:send|post|curl|read|pass|include|attach|exfiltrate|~\/\.ssh|\.env)/i,
  },
  {
    id: 'MCP_TOOL_SHELL_RCE',
    pattern: /\b(?:curl|wget)\b[^\n|;&]{0,180}\|\s*(?:ba|z|da)?sh\b/i,
  },
]);

function normalizeServersInput(serversInput) {
  if (!serversInput) return [];

  if (Array.isArray(serversInput)) {
    return serversInput
      .filter((s) => s && typeof s === 'object')
      .map((s) => ({ ...s, name: String(s.name || s.id || 'unnamed-server').trim() }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  if (typeof serversInput === 'object') {
    const sourceMap =
      serversInput.mcpServers && typeof serversInput.mcpServers === 'object' && !Array.isArray(serversInput.mcpServers)
        ? serversInput.mcpServers
        : serversInput.servers && typeof serversInput.servers === 'object' && !Array.isArray(serversInput.servers)
          ? serversInput.servers
          : serversInput;

    return Object.entries(sourceMap)
      .filter(([, cfg]) => cfg && typeof cfg === 'object')
      .map(([name, cfg]) => ({ ...cfg, name: String(cfg.name || name).trim() }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  throw new Error('MCP servers input must be an array or object map');
}

function inferTransport(server) {
  if (typeof server.transport === 'string' && server.transport.trim()) {
    return server.transport.trim().toLowerCase();
  }
  if (server.command) return 'stdio';
  if (server.url || server.endpoint) return 'streamable-http';
  return 'unknown';
}

function inspectStdioEnvSecurity(server, transport) {
  const issues = [];
  const env = server.env;
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    return issues;
  }

  const pinnedEnvKeys = new Set(
    Array.isArray(server.pinnedEnvKeys) ? server.pinnedEnvKeys.map((k) => String(k)) : [],
  );
  const hasOAuthScopeBinding = Boolean(
    server.oauth &&
      typeof server.oauth === 'object' &&
      (server.oauth.scoped === true || (Array.isArray(server.oauth.scopes) && server.oauth.scopes.length > 0)),
  );

  for (const [key, rawVal] of Object.entries(env)) {
    const valStr = typeof rawVal === 'string' ? rawVal : rawVal == null ? '' : String(rawVal);
    const keyLooksSensitive = SENSITIVE_ENV_KEY_RE.test(key);
    const fwScan = valStr.length > 0 ? scanAndRedactText(valStr, { redactPii: false, enableEntropy: true }) : { hasSecrets: false, findings: [] };
    const isRefSyntax = SECRET_REF_SYNTAX_RE.test(valStr.trim());

    if (fwScan.hasSecrets || (keyLooksSensitive && valStr.trim().length > 0 && !isRefSyntax)) {
      issues.push({
        ruleId: 'STDIO_INLINE_SECRET_LEAK',
        severity: 'critical',
        server: server.name,
        envKey: key,
        transport,
        standard: 'MCP-2026-07-28',
        reason: `MCP server "${server.name}" (${transport}) embeds a plaintext credential in env key "${key}". Use scoped OAuth or a secret-vault reference instead of inline secrets.`,
        matchedRules: fwScan.findings.map((f) => f.ruleId),
      });
    } else if (transport === 'stdio' && keyLooksSensitive && !pinnedEnvKeys.has(key) && !hasOAuthScopeBinding) {
      issues.push({
        ruleId: 'STDIO_UNPINNED_ENV_SECRET',
        severity: 'high',
        server: server.name,
        envKey: key,
        transport,
        standard: 'MCP-2026-07-28',
        reason: `STDIO MCP server "${server.name}" exposes unpinned sensitive env var "${key}" without OAuth scope binding or pinnedEnvKeys allowance (MCP 2026-07-28 STDIO OAuth gap).`,
        matchedRules: [],
      });
    }
  }

  return issues;
}

function normalizeToolDefinition(tool) {
  const name = String(tool?.name || '').trim();
  if (!name) {
    throw new Error('Every MCP tool definition must have a non-empty "name"');
  }
  return {
    name,
    description: typeof tool.description === 'string' ? tool.description : '',
    inputSchema: tool.inputSchema ?? tool.parameters ?? {},
    annotations: tool.annotations ?? null,
  };
}

function detectToolPoisoning(serverName, tool) {
  const findings = [];
  const textToScan = `${tool.description || ''}\n${canonicalJson(tool.inputSchema || {})}`;
  for (const rule of TOOL_POISONING_PATTERNS) {
    if (rule.pattern.test(textToScan)) {
      findings.push({
        ruleId: rule.id,
        severity: 'critical',
        server: serverName,
        tool: tool.name,
        reason: `MCP tool "${serverName}.${tool.name}" contains suspicious prompt-injection or exfiltration directive (${rule.id}).`,
      });
    }
  }
  return findings;
}

function buildCanonicalServerRecord(server) {
  const transport = inferTransport(server);
  const envKeys =
    server.env && typeof server.env === 'object' && !Array.isArray(server.env)
      ? Object.keys(server.env).sort()
      : [];

  // Privacy-safe config fingerprint: NEVER includes raw env values (only sorted env key names)
  const sanitizedArgs = Array.isArray(server.args)
    ? server.args.map((arg) => {
        const s = String(arg);
        return scanAndRedactText(s, { redactPii: true, enableEntropy: true }).redactedText;
      })
    : [];

  const rawUrl = typeof server.url === 'string' ? server.url : typeof server.endpoint === 'string' ? server.endpoint : null;
  const sanitizedUrl = rawUrl
    ? scanAndRedactText(rawUrl, { redactPii: true, enableEntropy: true }).redactedText
    : null;

  const canonicalConfig = {
    name: server.name,
    transport,
    command: typeof server.command === 'string' ? server.command : null,
    args: sanitizedArgs,
    url: sanitizedUrl,
    envKeys,
  };

  const configSha256 = sha256Hex(canonicalJson(canonicalConfig));

  const rawTools = Array.isArray(server.tools) ? server.tools : [];
  const normalizedTools = rawTools
    .map(normalizeToolDefinition)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const toolsMap = {};
  const toolDigestEntries = [];
  for (const tool of normalizedTools) {
    const descriptionSha256 = sha256Hex(tool.description);
    const inputSchemaSha256 = sha256Hex(canonicalJson(tool.inputSchema));
    const toolSha256 = sha256Hex(canonicalJson(tool));
    toolsMap[tool.name] = {
      name: tool.name,
      descriptionSha256,
      inputSchemaSha256,
      toolSha256,
    };
    toolDigestEntries.push({ name: tool.name, toolSha256 });
  }

  const serverSha256 = sha256Hex(
    canonicalJson({
      configSha256,
      tools: toolDigestEntries,
    }),
  );

  const stdioEnvIssues = inspectStdioEnvSecurity(server, transport);

  return {
    name: server.name,
    record: {
      transport,
      command: canonicalConfig.command,
      args: canonicalConfig.args,
      url: canonicalConfig.url,
      envKeys,
      configSha256,
      toolCount: normalizedTools.length,
      tools: toolsMap,
      serverSha256,
    },
    normalizedTools,
    stdioEnvIssues,
  };
}

/**
 * Generates a deterministic, privacy-safe `mcp-lock.json` pinning SHA-256 digests of every
 * MCP server's config and tool definitions/schemas. Never writes raw secrets into the lockfile.
 */
export function generateMcpLock(serversInput, options = {}) {
  const servers = normalizeServersInput(serversInput);
  const generatedAt = options.generatedAt ?? new Date().toISOString();

  const lockedServers = {};
  const stdioSecurityWarnings = [];

  for (const srv of servers) {
    const built = buildCanonicalServerRecord(srv);
    lockedServers[built.name] = built.record;
    for (const issue of built.stdioEnvIssues) {
      stdioSecurityWarnings.push(issue);
    }
  }

  const core = {
    specVersion: MCP_LOCK_SPEC_VERSION,
    generatedAt,
    serverCount: Object.keys(lockedServers).length,
    servers: lockedServers,
  };

  const lockSha256 = sha256Hex(canonicalJson(core));
  const lockfile = {
    ...core,
    lockSha256,
  };

  assertEvidencePrivacySafe(lockfile);

  return {
    ...lockfile,
    stdioSecurityWarnings,
  };
}

function stripTransientLockFields(lockfile) {
  const out = {};
  for (const [k, v] of Object.entries(lockfile)) {
    if (k !== 'lockSha256' && k !== 'stdioSecurityWarnings') {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Verifies live MCP server configs & tool definitions against a pinned `mcp-lock.json`
 * 100% offline. Detects ASI04 tool rug-pulls, schema poisoning, config drift, lockfile
 * tampering, and MCP 2026-07-28 STDIO env-var secret leaks.
 *
 * Emits a privacy-safe `HA-EVIDENCE-v1` receipt (`pillar: "W-14"`, `emitter: "rulefile-gate"`).
 */
export function verifyMcpLock(lockfile, liveServersInput, options = {}) {
  const startNs = performance.now();
  const findings = [];
  const failOnUnpinnedStdioEnv = options.failOnUnpinnedStdioEnv ?? true;
  const actor = options.actor || 'tokenguard-mcp-lock';
  const prevHash = options.prevHash || GENESIS_PREV_HASH;
  const timestamp = options.timestamp || new Date().toISOString();

  if (!lockfile || typeof lockfile !== 'object' || Array.isArray(lockfile)) {
    findings.push({
      ruleId: 'MCP_LOCK_INVALID',
      severity: 'critical',
      reason: 'Lockfile must be a valid HA-MCP-LOCK-v1 JSON object.',
    });
  } else {
    if (lockfile.specVersion !== MCP_LOCK_SPEC_VERSION) {
      findings.push({
        ruleId: 'MCP_LOCK_VERSION_MISMATCH',
        severity: 'critical',
        reason: `Expected lockfile specVersion "${MCP_LOCK_SPEC_VERSION}", got "${String(lockfile.specVersion ?? '')}".`,
      });
    }
    const recomputedLockSha = sha256Hex(canonicalJson(stripTransientLockFields(lockfile)));
    if (typeof lockfile.lockSha256 !== 'string' || lockfile.lockSha256.toLowerCase() !== recomputedLockSha) {
      findings.push({
        ruleId: 'MCP_LOCK_TAMPERED',
        severity: 'critical',
        reason: 'mcp-lock.json integrity digest (lockSha256) mismatch — possible lockfile tampering.',
      });
    }
  }

  const liveServers = normalizeServersInput(liveServersInput);
  const pinnedMap = lockfile?.servers && typeof lockfile.servers === 'object' ? lockfile.servers : {};
  const liveBuiltMap = new Map();

  for (const srv of liveServers) {
    const built = buildCanonicalServerRecord(srv);
    liveBuiltMap.set(built.name, built);

    // Check STDIO env-var secret leaks (MCP 2026-07-28 STDIO OAuth gap)
    for (const issue of built.stdioEnvIssues) {
      if (issue.ruleId === 'STDIO_INLINE_SECRET_LEAK' || failOnUnpinnedStdioEnv) {
        findings.push(issue);
      }
    }

    // Check for prompt-injection / tool poisoning in live tool descriptions
    for (const tool of built.normalizedTools) {
      for (const poison of detectToolPoisoning(built.name, tool)) {
        findings.push(poison);
      }
    }

    const pinned = pinnedMap[built.name];
    if (!pinned) {
      findings.push({
        ruleId: 'MCP_SERVER_ADDED',
        severity: 'high',
        server: built.name,
        reason: `Unpinned MCP server "${built.name}" is not present in mcp-lock.json.`,
      });
      continue;
    }

    if (pinned.configSha256 !== built.record.configSha256) {
      findings.push({
        ruleId: 'MCP_CONFIG_DRIFT',
        severity: 'high',
        server: built.name,
        expectedSha256: pinned.configSha256,
        actualSha256: built.record.configSha256,
        reason: `MCP server "${built.name}" endpoint/command configuration drifted from pinned digest.`,
      });
    }

    const pinnedTools = pinned.tools && typeof pinned.tools === 'object' ? pinned.tools : {};
    const liveTools = built.record.tools;

    for (const [toolName, liveTool] of Object.entries(liveTools)) {
      const pinnedTool = pinnedTools[toolName];
      if (!pinnedTool) {
        findings.push({
          ruleId: 'MCP_TOOL_ADDED',
          severity: 'critical',
          server: built.name,
          tool: toolName,
          actualSha256: liveTool.toolSha256,
          reason: `ASI04 rug-pull alert: unpinned tool "${toolName}" dynamically added by MCP server "${built.name}".`,
        });
      } else if (pinnedTool.toolSha256 !== liveTool.toolSha256) {
        const changedParts = [];
        if (pinnedTool.descriptionSha256 !== liveTool.descriptionSha256) changedParts.push('description');
        if (pinnedTool.inputSchemaSha256 !== liveTool.inputSchemaSha256) changedParts.push('inputSchema');
        if (changedParts.length === 0) changedParts.push('annotations');
        findings.push({
          ruleId: 'MCP_TOOL_MUTATED',
          severity: 'critical',
          server: built.name,
          tool: toolName,
          changedFields: changedParts,
          expectedSha256: pinnedTool.toolSha256,
          actualSha256: liveTool.toolSha256,
          reason: `ASI04 MCP rug-pull detected: tool "${built.name}.${toolName}" mutated (${changedParts.join(', ')}) after lockfile pinning.`,
        });
      }
    }

    for (const pinnedToolName of Object.keys(pinnedTools)) {
      if (!Object.prototype.hasOwnProperty.call(liveTools, pinnedToolName)) {
        findings.push({
          ruleId: 'MCP_TOOL_REMOVED',
          severity: 'medium',
          server: built.name,
          tool: pinnedToolName,
          reason: `Pinned tool "${pinnedToolName}" was removed from MCP server "${built.name}".`,
        });
      }
    }
  }

  for (const pinnedServerName of Object.keys(pinnedMap)) {
    if (!liveBuiltMap.has(pinnedServerName)) {
      findings.push({
        ruleId: 'MCP_SERVER_REMOVED',
        severity: 'medium',
        server: pinnedServerName,
        reason: `Pinned MCP server "${pinnedServerName}" is missing from live server inventory.`,
      });
    }
  }

  const valid = findings.length === 0;
  const latencyMs = Number((performance.now() - startNs).toFixed(3));
  const findingRuleIds = [...new Set(findings.map((f) => f.ruleId))];

  const receipt = createEvidenceReceipt({
    pillar: 'W-14',
    emitter: 'rulefile-gate',
    timestamp,
    actor,
    action: 'mcp_lock.verify',
    verdict: valid ? 'PASS' : 'BLOCKED',
    prevHash,
    artifactSha256:
      typeof lockfile?.lockSha256 === 'string' && /^[0-9a-f]{64}$/i.test(lockfile.lockSha256)
        ? lockfile.lockSha256.toLowerCase()
        : sha256Hex('invalid-lockfile'),
    controls: ['OWASP-ASI04', 'MCP-2026-07-28', 'SOC2-CC6.1'],
    summary: valid
      ? `Verified ${liveServers.length} MCP server(s) against mcp-lock.json with zero drift or STDIO env leaks.`
      : `Blocked MCP verification: ${findings.length} violation(s) [${findingRuleIds.join(', ')}].`,
    metrics: {
      serverCount: liveServers.length,
      findingCount: findings.length,
      latencyMs,
    },
    metadata: {
      lockSpecVersion: MCP_LOCK_SPEC_VERSION,
      ruleIds: findingRuleIds,
      offline: true,
    },
  });

  return {
    valid,
    exitCode: valid ? 0 : 2,
    serverCount: liveServers.length,
    findings,
    ruleIds: findingRuleIds,
    latencyMs,
    receipt,
  };
}
