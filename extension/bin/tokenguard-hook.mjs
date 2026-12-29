#!/usr/bin/env node
/**
 * TokenGuard IDE — Native Zero-Proxy `PreToolUse` & `mcp-lock.json` CLI (`tokenguard-hook`)
 *
 * Strictly zero network egress (`0` fetch calls).
 * Claude Code / Cursor Hook Protocol:
 *   - Reads `PreToolUse` JSON payload from stdin
 *   - Exits `0` when allowed
 *   - Exits `2` when blocked with actionable, secret-free stderr message
 *
 * Usage:
 *   echo '{"tool_name":"Bash","tool_input":{"command":"ls"}}' | tokenguard-hook
 *   tokenguard-hook pretooluse [--policy policy.sig.json --policy-pubkey <hex|pem>] [--receipt-log receipts.jsonl] [--json]
 *   tokenguard-hook mcp-lock generate <mcp-config.json> [--out mcp-lock.json]
 *   tokenguard-hook mcp-lock verify <mcp-lock.json> <live-mcp-config.json> [--receipt-log receipts.jsonl]
 *   tokenguard-hook license verify <HA1-token> --pubkey <hex|pem|b64url>
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  evaluatePreToolUse,
  evaluatePreToolUseAsync,
  EXIT_ALLOW,
  EXIT_BLOCK,
  GENESIS_PREV_HASH,
} from '../src/pretooluse.mjs';
import { generateMcpLock, verifyMcpLock } from '../src/mcpLock.mjs';
import { verifyOfflineProLicense } from '../src/offlineLicense.mjs';

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function getLastReceiptHash(logPath) {
  if (!logPath || !existsSync(logPath)) return GENESIS_PREV_HASH;
  try {
    const raw = readFileSync(logPath, 'utf8').trim();
    if (!raw) return GENESIS_PREV_HASH;
    const lines = raw.split(/\r?\n/).filter(Boolean);
    const last = JSON.parse(lines[lines.length - 1]);
    return typeof last.receiptHash === 'string' ? last.receiptHash : GENESIS_PREV_HASH;
  } catch {
    return GENESIS_PREV_HASH;
  }
}

function persistReceipt(logPath, receipt) {
  if (!logPath || !receipt) return;
  mkdirSync(dirname(logPath), { recursive: true });
  appendFileSync(logPath, `${JSON.stringify(receipt)}\n`, 'utf8');
}

function loadPubKeyArg(val) {
  if (!val) return null;
  if (existsSync(val)) {
    return readFileSync(val, 'utf8').trim();
  }
  return String(val).trim();
}

async function handlePreToolUse(flags) {
  const rawInput = (await readStdin()).trim();
  if (!rawInput) {
    process.stderr.write('[TokenGuard PreToolUse] Empty stdin payload; allowing no-op.\n');
    process.exit(EXIT_ALLOW);
  }

  let event;
  try {
    event = JSON.parse(rawInput);
  } catch {
    process.stderr.write('[TokenGuard PreToolUse BLOCKED] Invalid JSON hook payload on stdin.\n');
    process.exit(EXIT_BLOCK);
  }

  const receiptLog = typeof flags['receipt-log'] === 'string' ? flags['receipt-log'] : null;
  const prevHash = getLastReceiptHash(receiptLog);

  const policyPath = typeof flags.policy === 'string' ? flags.policy : null;
  const policyPubKey = loadPubKeyArg(flags['policy-pubkey']);
  const licenseToken = typeof flags.license === 'string' ? flags.license : process.env.TOKENGUARD_PRO_LICENSE || null;
  const licensePubKey = loadPubKeyArg(flags['license-pubkey'] || process.env.TOKENGUARD_LICENSE_PUBKEY);

  let result;
  if (policyPath || (licenseToken && licensePubKey)) {
    const policyPack = policyPath ? JSON.parse(readFileSync(policyPath, 'utf8')) : null;
    result = await evaluatePreToolUseAsync(event, {
      prevHash,
      policyPack,
      policyPublicKey: policyPubKey,
      policyMinSeq: flags['min-seq'] ? Number(flags['min-seq']) : 1,
      licenseToken,
      licensePublicKey: licensePubKey,
    });
  } else {
    result = evaluatePreToolUse(event, { prevHash });
  }

  if (receiptLog) {
    persistReceipt(receiptLog, result.receipt);
  }

  if (flags.json) {
    process.stdout.write(`${JSON.stringify(result)}\n`);
  }

  if (!result.allowed) {
    process.stderr.write(`${result.stderr}\n`);
    process.exit(EXIT_BLOCK);
  }

  process.exit(EXIT_ALLOW);
}

function handleMcpLock(subcommand, positional, flags) {
  if (subcommand === 'generate') {
    const inputPath = positional[0];
    if (!inputPath) {
      process.stderr.write('Usage: tokenguard-hook mcp-lock generate <mcp-config.json> [--out mcp-lock.json]\n');
      process.exit(1);
    }
    const servers = JSON.parse(readFileSync(inputPath, 'utf8'));
    const lock = generateMcpLock(servers);
    const outPath = typeof flags.out === 'string' ? flags.out : null;
    const output = `${JSON.stringify(lock, null, 2)}\n`;
    if (outPath) {
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, output, 'utf8');
    } else {
      process.stdout.write(output);
    }
    process.exit(EXIT_ALLOW);
  }

  if (subcommand === 'verify') {
    const lockPath = positional[0];
    const livePath = positional[1];
    if (!lockPath || !livePath) {
      process.stderr.write('Usage: tokenguard-hook mcp-lock verify <mcp-lock.json> <live-mcp-config.json>\n');
      process.exit(1);
    }
    const lockfile = JSON.parse(readFileSync(lockPath, 'utf8'));
    const liveServers = JSON.parse(readFileSync(livePath, 'utf8'));
    const receiptLog = typeof flags['receipt-log'] === 'string' ? flags['receipt-log'] : null;
    const prevHash = getLastReceiptHash(receiptLog);

    const res = verifyMcpLock(lockfile, liveServers, { prevHash });
    if (receiptLog) persistReceipt(receiptLog, res.receipt);

    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    if (!res.valid) {
      for (const f of res.findings) {
        process.stderr.write(`[TokenGuard mcp-lock BLOCKED] [${f.ruleId}] ${f.reason}\n`);
      }
      process.exit(EXIT_BLOCK);
    }
    process.exit(EXIT_ALLOW);
  }

  process.stderr.write(`Unknown mcp-lock subcommand "${subcommand}". Expected "generate" or "verify".\n`);
  process.exit(1);
}

async function handleLicense(subcommand, positional, flags) {
  if (subcommand !== 'verify') {
    process.stderr.write('Usage: tokenguard-hook license verify <HA1-token> --pubkey <hex|pem|b64url>\n');
    process.exit(1);
  }
  const token = positional[0];
  const pubKey = loadPubKeyArg(flags.pubkey);
  const res = await verifyOfflineProLicense(token, pubKey);
  process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  process.exit(res.valid ? EXIT_ALLOW : EXIT_BLOCK);
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0] || 'pretooluse';

  if (cmd === 'pretooluse') {
    await handlePreToolUse(flags);
    return;
  }
  if (cmd === 'mcp-lock') {
    handleMcpLock(positional[1], positional.slice(2), flags);
    return;
  }
  if (cmd === 'license') {
    await handleLicense(positional[1], positional.slice(2), flags);
    return;
  }

  process.stderr.write(`Unknown command "${cmd}". Supported: pretooluse, mcp-lock, license.\n`);
  process.exit(1);
}

main().catch((err) => {
  process.stderr.write(`[TokenGuard PreToolUse ERROR] ${err?.message || String(err)}\n`);
  process.exit(EXIT_BLOCK);
});
