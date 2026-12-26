import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { auditInstructionBloat, formatInstructionAuditMarkdown } from '../src/instructionAudit.mjs';

test('detects oversized instruction files, cross-file duplicates, and emits ICM layered routing recommendations', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tg-icm-'));
  try {
    const sharedRule = 'Always run full unit tests with race detection enabled before pushing any production release tag.';
    const filler = Array.from(
      { length: 80 },
      (_, i) => `Legacy runbook rule #${i + 1}: verify service configuration and logging conventions carefully.`
    ).join('\n');
    writeFileSync(join(dir, 'CLAUDE.md'), `# Claude Instructions\n${sharedRule}\n${filler}\n`, 'utf8');
    writeFileSync(join(dir, 'AGENTS.md'), `# Agents\n${sharedRule}\n`, 'utf8');

    const res = auditInstructionBloat(dir);
    assert.equal(res.status, 'bloat_detected');
    assert.equal(res.files.length, 2);
    assert.equal(res.duplicateLongLines, 1);
    assert.ok(res.totalBytes > 4096);
    assert.equal(res.recommendations.length, 3);
    assert.equal(res.recommendations[0].id, 'icm-layered-routing');
    assert.equal(res.recommendations[1].id, 'icm-canonical-shims');
    assert.equal(res.recommendations[2].id, 'icm-progressive-skills');

    const md = formatInstructionAuditMarkdown(res);
    assert.match(md, /ICM Layered Context Routing/);
    assert.equal(md.includes(sharedRule), false, 'must never leak raw instruction text into report');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ignores symlinks and oversized >512 KB files safely while recognizing project skills', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tg-icm-safe-'));
  const outside = mkdtempSync(join(tmpdir(), 'tg-icm-ext-'));
  try {
    writeFileSync(join(outside, 'secret.md'), 'secret content', 'utf8');
    symlinkSync(join(outside, 'secret.md'), join(dir, 'CLAUDE.md'));
    writeFileSync(join(dir, 'AGENTS.md'), 'x'.repeat(512 * 1024 + 10), 'utf8');
    mkdirSync(join(dir, '.agents', 'skills', 'deploy-check'), { recursive: true });
    writeFileSync(join(dir, '.agents', 'skills', 'deploy-check', 'SKILL.md'), '# Deploy Check\n', 'utf8');

    const res = auditInstructionBloat(dir);
    assert.equal(res.files.length, 0);
    assert.deepEqual(res.projectSkills, ['deploy-check']);
    assert.ok(res.warnings.length >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});
