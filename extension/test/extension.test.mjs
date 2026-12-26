import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createExtensionController } from '../src/extension.mjs';
import { startWorkerNodeServer } from '../../worker/src/nodeServer.mjs';
import { signStripeWebhookPayload } from '../../worker/src/crypto.mjs';

function createMockVscode(workspaceRoot, configOverrides = {}) {
  const registeredCommands = new Map();
  const diagnosticsStore = new Map();
  const messages = [];
  let clipboardText = '';

  const configMap = new Map(Object.entries(configOverrides));

  return {
    registeredCommands,
    diagnosticsStore,
    messages,
    getClipboard: () => clipboardText,
    StatusBarAlignment: { Left: 1, Right: 2 },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    ThemeColor: class ThemeColor {
      constructor(id) {
        this.id = id;
      }
    },
    Range: class Range {
      constructor(start, end) {
        this.start = start;
        this.end = end;
      }
    },
    Diagnostic: class Diagnostic {
      constructor(range, message, severity) {
        this.range = range;
        this.message = message;
        this.severity = severity;
      }
    },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: workspaceRoot } }],
      getConfiguration: () => ({
        get: (key, defaultVal) => (configMap.has(key) ? configMap.get(key) : defaultVal),
        update: async (key, val) => {
          configMap.set(key, val);
        },
      }),
      onDidChangeTextDocument: () => ({ dispose() {} }),
      onDidOpenTextDocument: () => ({ dispose() {} }),
    },
    languages: {
      createDiagnosticCollection: () => ({
        set: (uri, list) => diagnosticsStore.set(String(uri), list),
        dispose() {},
      }),
    },
    window: {
      createStatusBarItem: () => ({
        text: '',
        tooltip: '',
        show() {
          this.visible = true;
        },
        dispose() {},
      }),
      showInformationMessage: (msg) => messages.push({ level: 'info', msg }),
      showWarningMessage: (msg) => messages.push({ level: 'warn', msg }),
      showErrorMessage: (msg) => messages.push({ level: 'error', msg }),
      showInputBox: async () => '',
    },
    commands: {
      registerCommand: (id, handler) => {
        registeredCommands.set(id, handler);
        return { dispose() {} };
      },
    },
    env: {
      clipboard: {
        writeText: async (text) => {
          clipboardText = text;
        },
      },
    },
  };
}

test('VS Code host adapter wires status bar, inline diagnostics, workspace scan, audit export, and live Worker license activation', async () => {
  const workspaceDir = mkdtempSync(join(tmpdir(), 'tg-ext-ws-'));
  const fakeStripe = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
  writeFileSync(join(workspaceDir, '.env.sample'), `STRIPE_KEY=${fakeStripe}\n`, 'utf8');

  const worker = await startWorkerNodeServer({ port: 0 });
  const vscode = createMockVscode(workspaceDir, {
    'proxy.enabled': false,
    'license.serverUrl': worker.url,
  });

  const controller = createExtensionController(vscode, {
    skipAutoStartProxy: true,
    proxyPortOverride: 0,
  });

  try {
    const context = {
      subscriptions: [],
      globalStorageUri: { fsPath: join(workspaceDir, '.storage') },
    };
    await controller.activate(context);

    // All 6 commands registered
    for (const cmd of [
      'tokenguard.startProxy',
      'tokenguard.stopProxy',
      'tokenguard.exportAuditReport',
      'tokenguard.scanWorkspace',
      'tokenguard.activateLicense',
      'tokenguard.insertCommitTrailers',
    ]) {
      assert.ok(vscode.registeredCommands.has(cmd), `Missing command: ${cmd}`);
    }

    // Status bar active
    const sb = controller.getStatusBarItem();
    assert.ok(sb.text.includes('TG $0.00'));

    // Inline secret diagnostic on document edit
    const docText = `const k = "${fakeStripe}";`;
    const diags = controller.scanDocument({
      uri: 'file:///demo.ts',
      getText: () => docText,
      positionAt: (offset) => ({ line: 0, character: offset }),
    });
    assert.equal(diags.length, 1);
    assert.equal(diags[0].code, 'STRIPE_LIVE_KEY');

    // Workspace scan detects secret file
    const scanRes = await controller.scanWorkspace();
    assert.equal(scanRes.totalFindings, 1);

    // Record telemetry & export SOC 2 report
    controller.getTracker().recordEvent({
      repo: 'demo-repo',
      model: 'claude-sonnet-4-6',
      inputTokens: 1000,
      cachedInputTokens: 4000,
      outputTokens: 300,
      redactedCount: 1,
      redactedRules: { STRIPE_LIVE_KEY: 1 },
    });

    const exported = await controller.exportAuditReport();
    assert.ok(existsSync(exported.jsonPath));
    assert.ok(existsSync(exported.csvPath));
    assert.equal(readFileSync(exported.jsonPath, 'utf8').includes(fakeStripe), false);

    // Generate commit trailers to clipboard
    await controller.insertCommitTrailers();
    assert.ok(vscode.getClipboard().includes('AI-Assisted: claude-sonnet-4-6'));

    // Mint a real Team license via Stripe webhook on local Worker and activate it in extension
    const stripeBody = JSON.stringify({
      id: 'evt_ext_1',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_test_1',
          subscription: 'sub_ext_1',
          amount_total: 5900,
          metadata: { org_id: 'org_ide_test', tier: 'team' },
        },
      },
    });
    const sig = await signStripeWebhookPayload(stripeBody, worker.env.STRIPE_WEBHOOK_SECRET);
    const whResp = await fetch(`${worker.url}/webhooks/stripe`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': sig },
      body: stripeBody,
    });
    const whJson = await whResp.json();
    const mintedKey = whJson.provisioned.licenseKey;

    const activation = await controller.activateLicense(mintedKey);
    assert.equal(activation.valid, true);
    assert.equal(activation.tier, 'team');
    assert.equal(controller.getLicenseState().tier, 'team');
  } finally {
    await controller.deactivate();
    await worker.close();
    rmSync(workspaceDir, { recursive: true, force: true });
  }
});
