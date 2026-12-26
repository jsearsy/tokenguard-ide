import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

const MAX_FILE_BYTES = 512 * 1024;
const MAX_SKILL_ENTRIES = 250;
const ROOT_BLOAT_THRESHOLD_BYTES = 4096;
const MIN_DUPLICATE_LINE_CHARS = 60;

const INSTRUCTION_CANDIDATES = [
  'CLAUDE.md',
  'AGENTS.md',
  'GEMINI.md',
  '.cursorrules',
  '.windsurfrules',
  '.github/copilot-instructions.md',
];

const SKILL_ROOTS = ['.claude/skills', '.agents/skills', '.github/skills'];

function safeReadRegularFile(rootDir, relPath, warnings) {
  const fullPath = resolve(rootDir, relPath);
  const rel = relative(rootDir, fullPath);
  if (rel.startsWith('..') || rel.includes(`..${process.platform === 'win32' ? '\\' : '/'}`)) {
    return null;
  }

  // Verify every path segment under rootDir is non-symlink (symlink-safe traversal)
  const segments = rel.split(/[\\/]+/).filter(Boolean);
  let cursor = rootDir;
  for (let i = 0; i < segments.length; i += 1) {
    cursor = join(cursor, segments[i]);
    let st;
    try {
      st = lstatSync(cursor);
    } catch {
      return null;
    }
    if (st.isSymbolicLink()) {
      warnings.push(`Skipped symlinked path: ${relPath}`);
      return null;
    }
    const isLast = i === segments.length - 1;
    if (!isLast && !st.isDirectory()) return null;
    if (isLast) {
      if (!st.isFile()) return null;
      if (st.size > MAX_FILE_BYTES) {
        warnings.push(`Skipped oversized instruction file (>512 KB): ${relPath}`);
        return null;
      }
    }
  }

  try {
    return readFileSync(fullPath, 'utf8');
  } catch {
    return null;
  }
}

function discoverProjectSkills(rootDir, warnings) {
  const installed = new Set();
  for (const folder of SKILL_ROOTS) {
    const folderPath = resolve(rootDir, folder);
    let st;
    try {
      st = lstatSync(folderPath);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) {
      warnings.push(`Skipped symlinked skill directory: ${folder}`);
      continue;
    }
    if (!st.isDirectory()) continue;

    let names;
    try {
      names = readdirSync(folderPath).sort();
    } catch {
      continue;
    }
    if (names.length > MAX_SKILL_ENTRIES) {
      warnings.push(`Capped skill discovery at ${MAX_SKILL_ENTRIES} entries in ${folder}`);
    }
    for (const name of names.slice(0, MAX_SKILL_ENTRIES)) {
      const skillFile = join(folder, name, 'SKILL.md');
      if (safeReadRegularFile(rootDir, skillFile, warnings) !== null) {
        installed.add(name.toLowerCase());
      }
    }
  }
  return [...installed].sort();
}

/**
 * Audit a workspace's AI instruction files for byte/token bloat, duplicated long lines,
 * and generate concrete ICM (Instruction & Context Modularization) architecture recommendations.
 *
 * Security invariants:
 * - Zero external dependencies, zero network calls, zero file execution.
 * - Ignores symlinks and enforces a 512 KB per-file read cap.
 * - Never includes raw duplicated instruction text in output payloads.
 */
export function auditInstructionBloat(rootDir, options = {}) {
  const bloatThresholdBytes = options.bloatThresholdBytes ?? ROOT_BLOAT_THRESHOLD_BYTES;
  const promptsPerMonth = options.promptsPerMonth ?? 1000;
  const uncachedInputUsdPerMTok = options.uncachedInputUsdPerMTok ?? 3.0;
  const warnings = [];

  const files = [];
  const seenLongLines = new Set();
  let duplicateLongLines = 0;
  let totalBytes = 0;

  // Include optional .cursor/rules/*.mdc files (non-symlink, bounded)
  const candidates = [...INSTRUCTION_CANDIDATES];
  const cursorRulesDir = resolve(rootDir, '.cursor/rules');
  try {
    const st = lstatSync(cursorRulesDir);
    if (!st.isSymbolicLink() && st.isDirectory()) {
      for (const entry of readdirSync(cursorRulesDir).sort().slice(0, 50)) {
        if (entry.endsWith('.mdc') || entry.endsWith('.md')) {
          candidates.push(`.cursor/rules/${entry}`);
        }
      }
    } else if (st.isSymbolicLink()) {
      warnings.push('Skipped symlinked directory: .cursor/rules');
    }
  } catch {
    // No .cursor/rules directory
  }

  for (const relPath of candidates) {
    const content = safeReadRegularFile(rootDir, relPath, warnings);
    if (content === null) continue;

    const bytes = Buffer.byteLength(content, 'utf8');
    const estimatedTokens = Math.ceil(bytes / 4);
    const lines = content.split(/\r?\n/);
    let fileDuplicateLines = 0;

    for (const rawLine of lines) {
      const normalized = rawLine.trim().replace(/\s+/g, ' ');
      if (normalized.length < MIN_DUPLICATE_LINE_CHARS) continue;
      if (seenLongLines.has(normalized)) {
        duplicateLongLines += 1;
        fileDuplicateLines += 1;
      } else {
        seenLongLines.add(normalized);
      }
    }

    totalBytes += bytes;
    files.push({
      file: relPath,
      bytes,
      estimatedTokens,
      lineCount: lines.length,
      exceedsThreshold: bytes > bloatThresholdBytes,
      duplicateLongLines: fileDuplicateLines,
    });
  }

  const projectSkills = discoverProjectSkills(rootDir, warnings);
  const totalEstimatedTokens = Math.ceil(totalBytes / 4);
  const oversizedFiles = files.filter((f) => f.exceedsThreshold);
  const estimatedMonthlyUncachedCostUsd = Number(
    (((totalEstimatedTokens * promptsPerMonth) / 1_000_000) * uncachedInputUsdPerMTok).toFixed(4)
  );

  const recommendations = [];

  // 1. ICM Layered Routing for oversized (>4 KB) root instruction files
  if (oversizedFiles.length > 0 || totalBytes > bloatThresholdBytes) {
    const names = oversizedFiles.length > 0 ? oversizedFiles.map((f) => f.file).join(', ') : 'combined root instructions';
    recommendations.push({
      id: 'icm-layered-routing',
      priority: 'high',
      title: 'Apply ICM Layered Context Routing (< 2 KB Root Router)',
      why: `${names} total ${totalBytes} bytes (~${totalEstimatedTokens} est. tokens) across always-loaded instruction files, exceeding the ${bloatThresholdBytes}-byte ICM heuristic.`,
      action:
        'Trim root CLAUDE.md / AGENTS.md to a concise routing index (< 2 KB) and move deep playbooks into scoped stage folders (docs/research/, docs/design/, docs/implementation/) or on-demand SKILL.md modules.',
      validationCheck:
        'Benchmark 3 matched tasks before and after modularization; compare total input + output tokens (including retries) and verify acceptance criteria still pass.',
    });
  }

  // 2. Deduplicate repeated rules across multiple AI client files
  if (duplicateLongLines > 0) {
    recommendations.push({
      id: 'icm-canonical-shims',
      priority: 'high',
      title: 'Eliminate Cross-File Instruction Duplication via Canonical Shims',
      why: `Detected ${duplicateLongLines} repeated long line(s) (>= ${MIN_DUPLICATE_LINE_CHARS} chars) across instruction files, wasting input context and risking policy drift.`,
      action:
        'Designate one canonical policy file (e.g. AGENTS.md or .agents/rules/core.md) and replace duplicated paragraphs in client-specific files (CLAUDE.md, .cursorrules, copilot-instructions.md) with short 3-5 line pointers while keeping required client-specific entry points intact.',
      validationCheck:
        'Run the same representative task in each AI client before deleting duplicated lines to confirm every client still resolves the canonical rules.',
    });
  }

  // 3. Progressive Disclosure via Skills when recurring workflows bloat root context
  if (totalBytes > bloatThresholdBytes && projectSkills.length === 0) {
    recommendations.push({
      id: 'icm-progressive-skills',
      priority: 'medium',
      title: 'Extract Recurring Playbooks into On-Demand SKILL.md Modules',
      why: `Found ${totalBytes} bytes of always-on instructions and 0 project skill directories (.claude/skills, .agents/skills, .github/skills).`,
      action:
        'Move phase-specific workflows (deployment, security audits, release checklists, database migrations) into focused SKILL.md files so agents only load ~100 tokens of skill metadata at idle and pull full procedures only when invoked.',
      validationCheck:
        'Measure idle prompt token count and prompt-cache hit rate in TokenGuard IDE before and after extracting 1-2 recurring workflows into skills.',
    });
  }

  // 4. Healthy baseline / continuous A/B hygiene
  if (recommendations.length === 0) {
    recommendations.push({
      id: 'icm-healthy-baseline',
      priority: 'low',
      title: files.length === 0 ? 'Initialize a Lean ICM Routing File' : 'Maintain Lean ICM Hygiene & Measure Changes',
      why:
        files.length === 0
          ? 'No root AI instruction files (CLAUDE.md, AGENTS.md, .cursorrules, copilot-instructions.md) were detected.'
          : `Instruction footprint is lean (${totalBytes} bytes across ${files.length} file(s), 0 duplicated long lines, ${projectSkills.length} skill module(s)).`,
      action:
        files.length === 0
          ? 'Start with a concise (< 1.5 KB) AGENTS.md containing only project layout, test commands, and pointers to task-specific skills.'
          : 'Before adding new global rules, test whether the instruction belongs in an on-demand SKILL.md instead of always-loaded root context.',
      validationCheck:
        'Track total input, cached, output, and retry tokens across 3 matched runs whenever adding new workspace rules.',
    });
  }

  const status =
    oversizedFiles.length > 0 || duplicateLongLines >= 3
      ? 'bloat_detected'
      : duplicateLongLines > 0
        ? 'attention_needed'
        : 'healthy';

  return {
    status,
    bloatThresholdBytes,
    files,
    totalBytes,
    totalEstimatedTokens,
    duplicateLongLines,
    projectSkills,
    estimatedMonthlyUncachedCostUsd,
    recommendations: recommendations.slice(0, 3),
    warnings,
    disclaimer: 'Heuristics only: byte sizes (~4 bytes/token) are estimates, not exact model tokenizer counts.',
  };
}

/**
 * Format an ICM Instruction Bloat audit result as clean Markdown.
 */
export function formatInstructionAuditMarkdown(audit) {
  const lines = [
    '# TokenGuard IDE — AI Instruction Bloat & ICM Architecture Audit',
    '',
    `- **Status:** \`${audit.status}\``,
    `- **Always-On Footprint:** ${audit.totalBytes.toLocaleString()} bytes (~${audit.totalEstimatedTokens.toLocaleString()} est. tokens across ${audit.files.length} file(s))`,
    `- **Repeated Long Lines (>= 60 chars):** ${audit.duplicateLongLines}`,
    `- **Project Skill Modules:** ${audit.projectSkills.length}${audit.projectSkills.length ? ` (${audit.projectSkills.join(', ')})` : ''}`,
    `- **Est. Uncached Input Cost (1,000 prompts/mo @ $3/MTok):** $${audit.estimatedMonthlyUncachedCostUsd.toFixed(4)}/mo`,
    '',
  ];

  if (audit.files.length > 0) {
    lines.push('## Scanned Instruction Files', '', '| File | Bytes | Est. Tokens | Duplicated Lines | ICM Status |', '|---|---:|---:|---:|---|');
    for (const f of audit.files) {
      lines.push(
        `| \`${f.file}\` | ${f.bytes} | ~${f.estimatedTokens} | ${f.duplicateLongLines} | ${f.exceedsThreshold ? 'Over 4 KB threshold' : 'Lean'} |`
      );
    }
    lines.push('');
  }

  lines.push('## ICM Architecture Recommendations', '');
  audit.recommendations.forEach((rec, idx) => {
    lines.push(`### ${idx + 1}. ${rec.title} (\`${rec.priority}\`)`);
    lines.push(`- **Why:** ${rec.why}`);
    lines.push(`- **Try:** ${rec.action}`);
    lines.push(`- **Verify:** ${rec.validationCheck}`);
    lines.push('');
  });

  if (audit.warnings.length > 0) {
    lines.push('## Warnings', ...audit.warnings.map((w) => `- ${w}`), '');
  }
  lines.push(`_${audit.disclaimer}_`);
  return lines.join('\n');
}
