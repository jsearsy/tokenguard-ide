import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { scanAndRedactText } from './secretFirewall.mjs';
import { CostTracker } from './costTracker.mjs';
import { LocalProxy } from './localProxy.mjs';
import {
  buildComplianceReport,
  exportReportCsv,
  exportReportJson,
  generateCommitTrailers,
} from './provenance.mjs';
import {
  DEFAULT_LICENSE_SERVER_URL,
  TIER_FEATURES,
  isOfflineHa1License,
  parseLicenseKey,
  verifyLicenseOnline,
  verifyOfflineProLicense,
} from './licenseClient.mjs';
import { evaluatePreToolUse } from './pretooluse.mjs';
import {
  auditInstructionBloat,
  formatInstructionAuditMarkdown,
} from './instructionAudit.mjs';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.venv']);
const MAX_SCAN_FILE_BYTES = 512 * 1024;
const OFFLINE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

function readConfig(vscode) {
  const cfg = vscode.workspace.getConfiguration('tokenguard');
  return {
    proxyEnabled: cfg.get('proxy.enabled', true),
    proxyPort: cfg.get('proxy.port', 4199),
    proxyMode: cfg.get('proxy.mode', 'redact'),
    defaultUpstream: cfg.get('proxy.defaultUpstream', 'https://api.openai.com'),
    softDailyUsd: cfg.get('budget.softDailyUsd', 10),
    hardDailyUsd: cfg.get('budget.hardDailyUsd', 25),
    monthlyUsd: cfg.get('budget.monthlyUsd', 250),
    blockOnHardCap: cfg.get('budget.blockOnHardCap', false),
    redactPii: cfg.get('firewall.redactPii', true),
    enableEntropy: cfg.get('firewall.enableEntropy', true),
    entropyThreshold: cfg.get('firewall.entropyThreshold', 4.2),
    ignorePatterns: cfg.get('firewall.ignorePatterns', []),
    disabledRules: cfg.get('firewall.disabledRules', []),
    licenseKey: cfg.get('license.key', ''),
    licensePublicKey: cfg.get('license.publicKey', ''),
    licenseServerUrl: cfg.get('license.serverUrl', DEFAULT_LICENSE_SERVER_URL),
    showStatusBar: cfg.get('statusBar.show', true),
  };
}

function getWorkspaceRoot(vscode) {
  const folders = vscode.workspace.workspaceFolders;
  if (folders && folders.length > 0) {
    return folders[0].uri.fsPath;
  }
  return process.cwd();
}

function collectWorkspaceFiles(dir, out = []) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return out;
  }

  for (const name of entries) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      collectWorkspaceFiles(full, out);
    } else if (st.isFile() && st.size <= MAX_SCAN_FILE_BYTES) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Create a TokenGuard controller wired to a VS Code / Open VSX host API object.
 * Decoupled from `import('vscode')` so tests can inject a lightweight mock host.
 */
export function createExtensionController(vscode, options = {}) {
  let proxy = null;
  let tracker = null;
  let statusBarItem = null;
  let diagnostics = null;
  let licenseState = { valid: false, tier: 'free' };

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  function getFirewallOptions(cfg) {
    return {
      redactPii: cfg.redactPii,
      enableEntropy: cfg.enableEntropy,
      entropyThreshold: cfg.entropyThreshold,
      ignorePatterns: cfg.ignorePatterns,
      disabledRules: cfg.disabledRules,
    };
  }

  function updateStatusBar() {
    if (!statusBarItem || !tracker) return;
    const summary = tracker.getSummary();
    const proxyIcon = proxy ? 'shield' : 'circle-slash';
    const hitPct = (summary.overallCacheHitRate * 100).toFixed(0);
    statusBarItem.text = `$(${proxyIcon}) TG $${summary.dailySpendUsd.toFixed(2)} | Cache ${hitPct}%`;
    statusBarItem.tooltip = [
      `TokenGuard IDE (${licenseState.tier.toUpperCase()})`,
      `Proxy: ${proxy ? proxy.getAddress().url : 'stopped'}`,
      `Today: $${summary.dailySpendUsd.toFixed(4)} | Month: $${summary.monthlySpendUsd.toFixed(4)}`,
      `Prompt Cache Saved: $${summary.totalCacheSavingsUsd.toFixed(4)} (${hitPct}% hit rate)`,
      `Secrets Redacted: ${summary.totalRedactions} | Blocked: ${summary.totalBlocked}`,
    ].join('\n');

    if (summary.alerts.level === 'hard_exceeded' && vscode.ThemeColor) {
      statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    } else if (summary.alerts.level === 'soft_warning' && vscode.ThemeColor) {
      statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
      statusBarItem.backgroundColor = undefined;
    }
  }

  function scanDocument(document) {
    if (!diagnostics || !document || typeof document.getText !== 'function') return [];
    const cfg = readConfig(vscode);
    const text = document.getText();
    const result = scanAndRedactText(text, getFirewallOptions(cfg));

    const diags = result.findings.map((finding) => {
      const startPos = document.positionAt(finding.start);
      const endPos = document.positionAt(finding.end);
      const range = new vscode.Range(startPos, endPos);
      const severity =
        finding.severity === 'critical' || finding.severity === 'high'
          ? vscode.DiagnosticSeverity.Error
          : vscode.DiagnosticSeverity.Warning;
      const diag = new vscode.Diagnostic(
        range,
        `TokenGuard: ${finding.ruleId} detected (will be redacted to ${finding.placeholder} before reaching AI models).`,
        severity
      );
      diag.source = 'TokenGuard';
      diag.code = finding.ruleId;
      return diag;
    });

    diagnostics.set(document.uri, diags);
    return diags;
  }

  async function startProxy() {
    const cfg = readConfig(vscode);
    if (proxy) {
      vscode.window.showInformationMessage(`TokenGuard proxy already running at ${proxy.getAddress().url}`);
      return proxy.getAddress();
    }

    const root = getWorkspaceRoot(vscode);
    proxy = new LocalProxy({
      host: '127.0.0.1',
      port: options.proxyPortOverride ?? cfg.proxyPort,
      mode: cfg.proxyMode,
      repo: basename(root),
      defaultUpstream: cfg.defaultUpstream,
      costTracker: tracker,
      firewallOptions: getFirewallOptions(cfg),
      blockOnHardCap: cfg.blockOnHardCap,
      onEvent: () => {
        updateStatusBar();
        const summary = tracker.getSummary();
        if (summary.alerts.level === 'hard_exceeded') {
          vscode.window.showErrorMessage(summary.alerts.items[0].message);
        } else if (summary.alerts.level === 'soft_warning') {
          vscode.window.showWarningMessage(summary.alerts.items[0].message);
        }
      },
    });

    const addr = await proxy.start();
    updateStatusBar();
    vscode.window.showInformationMessage(`TokenGuard local AI proxy started at ${addr.url} (mode: ${cfg.proxyMode})`);
    return addr;
  }

  async function stopProxy() {
    if (!proxy) return;
    await proxy.stop();
    proxy = null;
    updateStatusBar();
    vscode.window.showInformationMessage('TokenGuard local AI proxy stopped.');
  }

  async function exportAuditReport() {
    const root = getWorkspaceRoot(vscode);
    const repoName = basename(root);
    const outDir = join(root, '.tokenguard', 'reports');
    mkdirSync(outDir, { recursive: true });

    const report = buildComplianceReport({
      events: tracker.getEvents(),
      repo: repoName,
      orgId: licenseState.orgId || 'local',
    });

    const jsonPath = join(outDir, `${report.reportId}.json`);
    const csvPath = join(outDir, `${report.reportId}.csv`);
    writeFileSync(jsonPath, exportReportJson(report), 'utf8');
    writeFileSync(csvPath, exportReportCsv(report), 'utf8');

    vscode.window.showInformationMessage(
      `TokenGuard SOC 2 / ISO 42001 audit exported (${report.summary.totalEvents} events, 0 source code): ${jsonPath}`
    );
    return { report, jsonPath, csvPath };
  }

  async function scanWorkspace() {
    const cfg = readConfig(vscode);
    const root = getWorkspaceRoot(vscode);
    const files = collectWorkspaceFiles(root);
    const fwOpts = getFirewallOptions(cfg);
    const findingsByFile = [];
    let totalFindings = 0;

    for (const filePath of files) {
      let content;
      try {
        content = readFileSync(filePath, 'utf8');
      } catch {
        continue;
      }
      if (content.includes('\0')) continue; // Skip binary files
      const res = scanAndRedactText(content, fwOpts);
      if (res.hasSecrets) {
        totalFindings += res.findings.length;
        findingsByFile.push({
          filePath,
          count: res.findings.length,
          rules: res.countsByRule,
        });
      }
    }

    const msg =
      totalFindings === 0
        ? `TokenGuard workspace scan clean (${files.length} files checked).`
        : `TokenGuard found ${totalFindings} potential secret/PII item(s) across ${findingsByFile.length} file(s).`;

    if (totalFindings > 0) {
      vscode.window.showWarningMessage(msg);
    } else {
      vscode.window.showInformationMessage(msg);
    }

    return { scannedFiles: files.length, totalFindings, findingsByFile };
  }

  async function activateLicense(providedKey, verifyOpts = {}) {
    const cfg = readConfig(vscode);
    const key =
      providedKey ??
      (await vscode.window.showInputBox({
        prompt: 'Enter your TokenGuard license key (offline HA1.* Ed25519 key or TG-TEAM/TG-ORG key)',
        password: false,
        value: cfg.licenseKey,
      }));

    if (!key) return { valid: false, tier: 'free', reason: 'Cancelled' };

    const trimmedKey = key.trim();
    let result;
    if (isOfflineHa1License(trimmedKey)) {
      const pubKey = verifyOpts.publicKey ?? options.licensePublicKey ?? cfg.licensePublicKey;
      result = await verifyOfflineProLicense(trimmedKey, pubKey, verifyOpts);
    } else {
      result = await verifyLicenseOnline({
        licenseKey: trimmedKey,
        serverUrl: cfg.licenseServerUrl,
        fetchImpl,
      });
    }

    if (result.valid) {
      licenseState = result;
      const keyToStore = result.refreshedLicenseKey || trimmedKey;
      const config = vscode.workspace.getConfiguration('tokenguard');
      if (typeof config.update === 'function') {
        await config.update('license.key', keyToStore, true);
      }
      updateStatusBar();
      const seatSummary = result.offline
        ? `${result.seats} seat(s), verified 100% offline`
        : `${result.seatsUsed}/${result.seatCap} seats`;
      vscode.window.showInformationMessage(
        `TokenGuard ${result.tier.toUpperCase()} license active (${seatSummary}).`
      );
    } else {
      vscode.window.showErrorMessage(`TokenGuard license verification failed: ${result.reason}`);
    }

    return result;
  }

  async function runSelfTest() {
    const cfg = readConfig(vscode);
    const syntheticKey = ['sk', 'live', 'SelfTest0123456789ABCDEFGH'].join('_');
    const fwRes = scanAndRedactText(`Authorization: Bearer ${syntheticKey}`, getFirewallOptions(cfg));
    const hookRes = evaluatePreToolUse({
      tool_name: 'Bash',
      tool_input: { command: 'pip install pymupdf' },
    });

    const secretRedacted = fwRes.hasSecrets && !fwRes.redactedText.includes(syntheticKey);
    const preToolUseBlocked = hookRes.allowed === false && hookRes.exitCode === 2;
    const passed = secretRedacted && preToolUseBlocked;
    const summary = passed
      ? `TokenGuard Self-Test PASS: synthetic secret redacted locally & AGPL pre-install blocked in ${hookRes.latencyMs.toFixed(1)}ms (0 bytes left your machine).`
      : `TokenGuard Self-Test WARN: secretRedacted=${secretRedacted}, preToolUseBlocked=${preToolUseBlocked}.`;

    if (passed) {
      vscode.window.showInformationMessage(summary);
    } else {
      vscode.window.showWarningMessage(summary);
    }
    return {
      passed,
      secretRedacted,
      preToolUseBlocked,
      latencyMs: hookRes.latencyMs,
      redactedPreview: fwRes.redactedText,
      summary,
    };
  }

  async function copyPreToolUseSetup() {
    const hookConfig = JSON.stringify(
      {
        hooks: {
          PreToolUse: [
            {
              matcher: 'Bash|Write|Edit|MultiEdit',
              hooks: [
                {
                  type: 'command',
                  command: 'tokenguard-hook pretooluse',
                },
              ],
            },
          ],
        },
      },
      null,
      2
    );

    if (vscode.env?.clipboard?.writeText) {
      await vscode.env.clipboard.writeText(hookConfig);
    }
    vscode.window.showInformationMessage(
      'TokenGuard zero-proxy PreToolUse hook JSON copied to clipboard (paste into .claude/settings.json or Cursor hooks).'
    );
    return hookConfig;
  }

  async function copyQuickSetup() {
    const cfg = readConfig(vscode);
    const baseUrl = proxy ? proxy.getAddress().url : `http://127.0.0.1:${cfg.proxyPort}`;
    const snippet = [
      '# TokenGuard IDE — Local AI Firewall & Cost Telemetry Proxy',
      `# OpenAI / Cursor / Codex SDK:`,
      `export OPENAI_BASE_URL="${baseUrl}/v1"`,
      `# Anthropic / Claude Code:`,
      `export ANTHROPIC_BASE_URL="${baseUrl}"`,
      `# OpenRouter:`,
      `export OPENROUTER_BASE_URL="${baseUrl}/openrouter/api/v1"`,
      `# Google Gemini:`,
      `export GEMINI_API_BASE_URL="${baseUrl}/gemini"`,
    ].join('\n');

    if (vscode.env?.clipboard?.writeText) {
      await vscode.env.clipboard.writeText(snippet);
    }
    vscode.window.showInformationMessage(
      `TokenGuard quick-setup env vars copied to clipboard (proxy: ${baseUrl}).`
    );
    return snippet;
  }

  async function auditInstructions() {
    const root = getWorkspaceRoot(vscode);
    const audit = auditInstructionBloat(root);
    const markdown = formatInstructionAuditMarkdown(audit);
    const outDir = join(root, '.tokenguard', 'reports');
    mkdirSync(outDir, { recursive: true });
    const reportPath = join(outDir, 'icm-audit.md');
    writeFileSync(reportPath, markdown, 'utf8');

    const topRec = audit.recommendations[0]?.title || 'Maintain lean ICM hygiene';
    const summaryMsg =
      `TokenGuard ICM Audit (${audit.status}): ${audit.totalBytes} B (~${audit.totalEstimatedTokens} est. tokens, ${audit.duplicateLongLines} duplicate line(s)). Top action: ${topRec} -> ${reportPath}`;

    if (audit.status === 'bloat_detected') {
      vscode.window.showWarningMessage(summaryMsg);
    } else {
      vscode.window.showInformationMessage(summaryMsg);
    }
    return { audit, markdown, reportPath };
  }

  async function insertCommitTrailers() {
    const trailers = generateCommitTrailers(tracker.getEvents());
    if (vscode.env?.clipboard?.writeText) {
      await vscode.env.clipboard.writeText(trailers.text);
    }
    vscode.window.showInformationMessage(
      `TokenGuard AI commit trailers copied to clipboard (${trailers.metadata.models.join(', ') || 'no models'}).`
    );
    return trailers;
  }

  async function activate(context) {
    const cfg = readConfig(vscode);
    const storageDir = context?.globalStorageUri?.fsPath || join(getWorkspaceRoot(vscode), '.tokenguard');
    mkdirSync(storageDir, { recursive: true });

    tracker = new CostTracker({
      storagePath: options.storagePath ?? join(storageDir, 'events.jsonl'),
      softDailyBudgetUsd: cfg.softDailyUsd,
      hardDailyBudgetUsd: cfg.hardDailyUsd,
      monthlyBudgetUsd: cfg.monthlyUsd,
    });

    diagnostics = vscode.languages.createDiagnosticCollection('tokenguard');
    context.subscriptions.push(diagnostics);

    if (cfg.showStatusBar) {
      statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
      statusBarItem.command = 'tokenguard.exportAuditReport';
      statusBarItem.show();
      context.subscriptions.push(statusBarItem);
      updateStatusBar();
    }

    // Real-time document & paste secret diagnostics
    if (typeof vscode.workspace.onDidChangeTextDocument === 'function') {
      context.subscriptions.push(
        vscode.workspace.onDidChangeTextDocument((event) => scanDocument(event.document))
      );
    }
    if (typeof vscode.workspace.onDidOpenTextDocument === 'function') {
      context.subscriptions.push(
        vscode.workspace.onDidOpenTextDocument((doc) => scanDocument(doc))
      );
    }

    context.subscriptions.push(
      vscode.commands.registerCommand('tokenguard.startProxy', startProxy),
      vscode.commands.registerCommand('tokenguard.stopProxy', stopProxy),
      vscode.commands.registerCommand('tokenguard.quickSetup', copyQuickSetup),
      vscode.commands.registerCommand('tokenguard.copyPreToolUseSetup', copyPreToolUseSetup),
      vscode.commands.registerCommand('tokenguard.selfTest', runSelfTest),
      vscode.commands.registerCommand('tokenguard.auditInstructions', auditInstructions),
      vscode.commands.registerCommand('tokenguard.exportAuditReport', exportAuditReport),
      vscode.commands.registerCommand('tokenguard.scanWorkspace', scanWorkspace),
      vscode.commands.registerCommand('tokenguard.activateLicense', activateLicense),
      vscode.commands.registerCommand('tokenguard.insertCommitTrailers', insertCommitTrailers)
    );

    if (cfg.licenseKey) {
      if (isOfflineHa1License(cfg.licenseKey)) {
        const pubKey = options.licensePublicKey ?? cfg.licensePublicKey;
        if (pubKey) {
          const verified = await verifyOfflineProLicense(cfg.licenseKey, pubKey);
          if (verified.valid) {
            licenseState = verified;
          }
        }
      } else if (cfg.licenseServerUrl) {
        try {
          const verified = await verifyLicenseOnline({
            licenseKey: cfg.licenseKey,
            serverUrl: cfg.licenseServerUrl,
            fetchImpl,
          });
          if (verified.valid) {
            licenseState = verified;
            if (verified.refreshedLicenseKey) {
              const config = vscode.workspace.getConfiguration('tokenguard');
              if (typeof config.update === 'function') {
                await config.update('license.key', verified.refreshedLicenseKey, true);
              }
            }
          }
        } catch {
          // Offline resilience: honor structurally valid license within 7-day grace window
          const parsed = parseLicenseKey(cfg.licenseKey);
          const expMs = parsed.expiresAt ? Date.parse(parsed.expiresAt) : 0;
          if (parsed.validStructure && expMs + OFFLINE_GRACE_MS > Date.now()) {
            licenseState = {
              valid: true,
              offlineGrace: true,
              tier: parsed.tier,
              orgId: parsed.orgId,
              seatCap: parsed.seatCap,
              expiresAt: parsed.expiresAt,
              features: TIER_FEATURES[parsed.tier] || TIER_FEATURES.team,
            };
          }
        }
      }
    }

    if (cfg.proxyEnabled && !options.skipAutoStartProxy) {
      await startProxy();
    }

    updateStatusBar();
  }

  async function deactivate() {
    await stopProxy();
  }

  return {
    activate,
    deactivate,
    startProxy,
    stopProxy,
    copyQuickSetup,
    copyPreToolUseSetup,
    runSelfTest,
    auditInstructions,
    exportAuditReport,
    scanWorkspace,
    activateLicense,
    insertCommitTrailers,
    scanDocument,
    getTracker: () => tracker,
    getProxy: () => proxy,
    getStatusBarItem: () => statusBarItem,
    getLicenseState: () => licenseState,
  };
}

let activeController = null;

export async function activate(context) {
  const vscode = await import('vscode');
  activeController = createExtensionController(vscode);
  await activeController.activate(context);
}

export async function deactivate() {
  if (activeController) {
    await activeController.deactivate();
    activeController = null;
  }
}
