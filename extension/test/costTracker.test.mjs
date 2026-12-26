import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  calculateCost,
  normalizeUsage,
  resolveModelPricing,
  CostTracker,
} from '../src/costTracker.mjs';

test('calculates exact Anthropic prompt-cache hit rate and dollar savings', () => {
  // claude-sonnet-4-6: input=$3/1M, cached=$0.30/1M, cacheWrite=$3.75/1M, output=$15/1M
  const res = calculateCost({
    model: 'claude-sonnet-4-6',
    inputTokens: 100_000,
    cachedInputTokens: 400_000,
    cacheWriteTokens: 0,
    outputTokens: 20_000,
    inputIncludesCached: false,
  });

  assert.equal(res.provider, 'anthropic');
  assert.equal(res.totalInputTokens, 500_000);
  assert.equal(res.cacheHitRate, 0.8);
  assert.equal(res.inputCostUsd, 0.3);
  assert.equal(res.cachedInputCostUsd, 0.12);
  assert.equal(res.outputCostUsd, 0.3);
  assert.equal(res.totalCostUsd, 0.72);
  // 400k cached tokens saved ($3.00 - $0.30) * 0.4 = $1.08
  assert.equal(res.cacheSavingsUsd, 1.08);
});

test('calculates exact OpenAI GPT-5 and Gemini 2.5 Pro costs when prompt_tokens includes cached tokens', () => {
  // gpt-5: input=$2.50/1M, cached=$0.625/1M, output=$10/1M
  const openai = calculateCost({
    model: 'gpt-5',
    inputTokens: 1_000_000,
    cachedInputTokens: 600_000,
    outputTokens: 100_000,
    inputIncludesCached: true,
  });

  assert.equal(openai.uncachedInputTokens, 400_000);
  assert.equal(openai.cachedInputTokens, 600_000);
  assert.equal(openai.cacheHitRate, 0.6);
  assert.equal(openai.inputCostUsd, 1.0);
  assert.equal(openai.cachedInputCostUsd, 0.375);
  assert.equal(openai.outputCostUsd, 1.0);
  assert.equal(openai.totalCostUsd, 2.375);
  // 600k cached saved ($2.50 - $0.625) * 0.6 = $1.125
  assert.equal(openai.cacheSavingsUsd, 1.125);

  // gemini-2.5-pro: input=$1.25/1M, cached=$0.3125/1M, output=$10/1M
  const gemini = calculateCost({
    model: 'gemini-2.5-pro-preview-06',
    inputTokens: 200_000,
    cachedInputTokens: 100_000,
    outputTokens: 10_000,
    inputIncludesCached: true,
  });

  assert.equal(gemini.model, 'gemini-2.5-pro');
  assert.equal(gemini.provider, 'gemini');
  assert.equal(gemini.cacheHitRate, 0.5);
  assert.equal(gemini.inputCostUsd, 0.125);
  assert.equal(gemini.cachedInputCostUsd, 0.03125);
  assert.equal(gemini.outputCostUsd, 0.1);
  assert.equal(gemini.totalCostUsd, 0.25625);
  assert.equal(gemini.cacheSavingsUsd, 0.09375);
});

test('resolves OpenRouter prefixed and dated model IDs accurately', () => {
  const resolved = resolveModelPricing('anthropic/claude-opus-4-5-20260514:nitro');
  assert.equal(resolved.matched, true);
  assert.equal(resolved.normalizedModel, 'claude-opus-4-5');
  assert.equal(resolved.routerProvider, 'anthropic');
  assert.equal(resolved.pricing.inputPer1M, 15.0);
});

test('normalizes usage across OpenAI, Anthropic, and Gemini payloads', () => {
  const oa = normalizeUsage('openai', {
    model: 'gpt-4.1',
    usage: {
      prompt_tokens: 5000,
      prompt_tokens_details: { cached_tokens: 3000 },
      completion_tokens: 400,
    },
  });
  assert.equal(oa.inputTokens, 5000);
  assert.equal(oa.cachedInputTokens, 3000);
  assert.equal(oa.outputTokens, 400);
  assert.equal(oa.inputIncludesCached, true);

  const ant = normalizeUsage('anthropic', {
    model: 'claude-haiku-4-5',
    usage: {
      input_tokens: 1200,
      cache_read_input_tokens: 8800,
      cache_creation_input_tokens: 500,
      output_tokens: 300,
    },
  });
  assert.equal(ant.inputTokens, 1200);
  assert.equal(ant.cachedInputTokens, 8800);
  assert.equal(ant.cacheWriteTokens, 500);
  assert.equal(ant.inputIncludesCached, false);

  const gem = normalizeUsage('gemini', {
    modelVersion: 'gemini-3-flash',
    usageMetadata: {
      promptTokenCount: 10000,
      cachedContentTokenCount: 7500,
      candidatesTokenCount: 600,
    },
  });
  assert.equal(gem.provider, 'gemini');
  assert.equal(gem.cachedInputTokens, 7500);
});

test('CostTracker persists JSONL telemetry, triggers budget alerts, and emits cache recommendations', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tg-cost-'));
  const storagePath = join(dir, 'events.jsonl');
  const now = new Date('2026-12-26T12:00:00Z');

  try {
    const tracker = new CostTracker({
      storagePath,
      softDailyBudgetUsd: 5,
      hardDailyBudgetUsd: 10,
      monthlyBudgetUsd: 100,
    });

    // Simulate 6 expensive Opus calls with zero prompt caching
    for (let i = 0; i < 6; i += 1) {
      tracker.recordEvent({
        timestamp: now.toISOString(),
        repo: 'payments-api',
        model: 'claude-opus-4-6',
        inputTokens: 50_000,
        cachedInputTokens: 0,
        outputTokens: 15_000,
      });
    }

    // Reload from JSONL on disk in a brand-new instance
    const reloaded = new CostTracker({
      storagePath,
      softDailyBudgetUsd: 5,
      hardDailyBudgetUsd: 10,
      monthlyBudgetUsd: 100,
    });

    const summary = reloaded.getSummary({ now });
    assert.equal(summary.requestCount, 6);
    // Each call: 50k*$15/1M ($0.75) + 15k*$75/1M ($1.125) = $1.875 * 6 = $11.25
    assert.equal(summary.dailySpendUsd, 11.25);
    assert.equal(summary.monthlySpendUsd, 11.25);
    assert.equal(summary.byRepo['payments-api'].dailySpendUsd, 11.25);
    assert.equal(summary.alerts.level, 'hard_exceeded');
    assert.ok(summary.recommendations.some((r) => r.code === 'LOW_PROMPT_CACHE_HIT_RATE'));
    assert.ok(summary.recommendations.some((r) => r.code === 'HIGH_TIER_MODEL_OPTIMIZATION'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
