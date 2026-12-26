import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';

/**
 * Multi-Provider AI Cost & Prompt-Cache Telemetry Engine (Late-2026 Pricing).
 * All prices are USD per 1,000,000 tokens.
 */
export const PRICING_TABLE = {
  // Anthropic Claude (late 2026)
  'claude-opus-4-6': {
    provider: 'anthropic',
    inputPer1M: 15.0,
    cachedInputPer1M: 1.5,
    cacheWritePer1M: 18.75,
    outputPer1M: 75.0,
  },
  'claude-opus-4-5': {
    provider: 'anthropic',
    inputPer1M: 15.0,
    cachedInputPer1M: 1.5,
    cacheWritePer1M: 18.75,
    outputPer1M: 75.0,
  },
  'claude-sonnet-4-6': {
    provider: 'anthropic',
    inputPer1M: 3.0,
    cachedInputPer1M: 0.3,
    cacheWritePer1M: 3.75,
    outputPer1M: 15.0,
  },
  'claude-sonnet-4-5': {
    provider: 'anthropic',
    inputPer1M: 3.0,
    cachedInputPer1M: 0.3,
    cacheWritePer1M: 3.75,
    outputPer1M: 15.0,
  },
  'claude-haiku-4-5': {
    provider: 'anthropic',
    inputPer1M: 0.8,
    cachedInputPer1M: 0.08,
    cacheWritePer1M: 1.0,
    outputPer1M: 4.0,
  },
  'claude-3-7-sonnet': {
    provider: 'anthropic',
    inputPer1M: 3.0,
    cachedInputPer1M: 0.3,
    cacheWritePer1M: 3.75,
    outputPer1M: 15.0,
  },
  'claude-3-5-sonnet': {
    provider: 'anthropic',
    inputPer1M: 3.0,
    cachedInputPer1M: 0.3,
    cacheWritePer1M: 3.75,
    outputPer1M: 15.0,
  },
  'claude-3-5-haiku': {
    provider: 'anthropic',
    inputPer1M: 0.8,
    cachedInputPer1M: 0.08,
    cacheWritePer1M: 1.0,
    outputPer1M: 4.0,
  },

  // OpenAI (late 2026)
  'gpt-5': {
    provider: 'openai',
    inputPer1M: 2.5,
    cachedInputPer1M: 0.625,
    cacheWritePer1M: 2.5,
    outputPer1M: 10.0,
  },
  'gpt-5-mini': {
    provider: 'openai',
    inputPer1M: 0.4,
    cachedInputPer1M: 0.1,
    cacheWritePer1M: 0.4,
    outputPer1M: 1.6,
  },
  'gpt-4.1': {
    provider: 'openai',
    inputPer1M: 2.0,
    cachedInputPer1M: 0.5,
    cacheWritePer1M: 2.0,
    outputPer1M: 8.0,
  },
  'gpt-4.1-mini': {
    provider: 'openai',
    inputPer1M: 0.4,
    cachedInputPer1M: 0.1,
    cacheWritePer1M: 0.4,
    outputPer1M: 1.6,
  },
  'o3': {
    provider: 'openai',
    inputPer1M: 10.0,
    cachedInputPer1M: 2.5,
    cacheWritePer1M: 10.0,
    outputPer1M: 40.0,
  },
  'o4-mini': {
    provider: 'openai',
    inputPer1M: 1.1,
    cachedInputPer1M: 0.275,
    cacheWritePer1M: 1.1,
    outputPer1M: 4.4,
  },

  // Google Gemini (late 2026)
  'gemini-3-pro': {
    provider: 'gemini',
    inputPer1M: 1.5,
    cachedInputPer1M: 0.375,
    cacheWritePer1M: 1.5,
    outputPer1M: 10.0,
  },
  'gemini-3-flash': {
    provider: 'gemini',
    inputPer1M: 0.2,
    cachedInputPer1M: 0.05,
    cacheWritePer1M: 0.2,
    outputPer1M: 0.8,
  },
  'gemini-2.5-pro': {
    provider: 'gemini',
    inputPer1M: 1.25,
    cachedInputPer1M: 0.3125,
    cacheWritePer1M: 1.25,
    outputPer1M: 10.0,
  },
  'gemini-2.5-flash': {
    provider: 'gemini',
    inputPer1M: 0.15,
    cachedInputPer1M: 0.0375,
    cacheWritePer1M: 0.15,
    outputPer1M: 0.6,
  },
};

export const FALLBACK_PRICING = {
  provider: 'unknown',
  inputPer1M: 2.0,
  cachedInputPer1M: 0.5,
  cacheWritePer1M: 2.0,
  outputPer1M: 8.0,
};

/**
 * Normalize provider-prefixed (OpenRouter) or dated model identifiers.
 * Example: "anthropic/claude-sonnet-4-5-20260514" -> "claude-sonnet-4-5"
 * @param {string} rawModel
 * @returns {{ normalizedModel: string, pricing: object, matched: boolean, routerProvider?: string }}
 */
export function resolveModelPricing(rawModel) {
  if (!rawModel || typeof rawModel !== 'string') {
    return { normalizedModel: 'unknown', pricing: FALLBACK_PRICING, matched: false };
  }

  let cleaned = rawModel.trim().toLowerCase();
  let routerProvider;
  if (cleaned.includes('/')) {
    const parts = cleaned.split('/');
    routerProvider = parts[0];
    cleaned = parts.slice(1).join('/');
  }

  // Strip OpenRouter suffixes like :nitro, :floor, :free
  cleaned = cleaned.replace(/:[a-z0-9_-]+$/i, '');

  // Exact match
  if (PRICING_TABLE[cleaned]) {
    return { normalizedModel: cleaned, pricing: PRICING_TABLE[cleaned], matched: true, routerProvider };
  }

  // Strip trailing date snapshot e.g. -20260514 or -2026-05-14
  const withoutDate = cleaned.replace(/-\d{4}-?\d{2}-?\d{2}$/, '');
  if (PRICING_TABLE[withoutDate]) {
    return { normalizedModel: withoutDate, pricing: PRICING_TABLE[withoutDate], matched: true, routerProvider };
  }

  // Longest prefix match (e.g. "gemini-2.5-pro-preview-06" -> "gemini-2.5-pro")
  const keys = Object.keys(PRICING_TABLE).sort((a, b) => b.length - a.length);
  for (const key of keys) {
    if (cleaned.startsWith(key) || withoutDate.startsWith(key)) {
      return { normalizedModel: key, pricing: PRICING_TABLE[key], matched: true, routerProvider };
    }
  }

  return { normalizedModel: cleaned, pricing: FALLBACK_PRICING, matched: false, routerProvider };
}

function roundUsd(n) {
  return Number(n.toFixed(6));
}

/**
 * Compute exact USD cost and prompt-cache savings for a single model invocation.
 *
 * @param {object} params
 * @param {string} params.model
 * @param {number} [params.inputTokens=0] - Uncached input tokens (or total if inputIncludesCached=true)
 * @param {number} [params.cachedInputTokens=0]
 * @param {number} [params.cacheWriteTokens=0]
 * @param {number} [params.outputTokens=0]
 * @param {boolean} [params.inputIncludesCached=false]
 */
export function calculateCost({
  model,
  inputTokens = 0,
  cachedInputTokens = 0,
  cacheWriteTokens = 0,
  outputTokens = 0,
  inputIncludesCached = false,
}) {
  const { normalizedModel, pricing, matched } = resolveModelPricing(model);

  const cached = Math.max(0, Number(cachedInputTokens) || 0);
  const cacheWrite = Math.max(0, Number(cacheWriteTokens) || 0);
  const rawInput = Math.max(0, Number(inputTokens) || 0);
  const uncachedInput = inputIncludesCached ? Math.max(0, rawInput - cached) : rawInput;
  const output = Math.max(0, Number(outputTokens) || 0);

  const inputCostUsd = (uncachedInput / 1_000_000) * pricing.inputPer1M;
  const cachedInputCostUsd = (cached / 1_000_000) * pricing.cachedInputPer1M;
  const cacheWriteCostUsd = (cacheWrite / 1_000_000) * (pricing.cacheWritePer1M ?? pricing.inputPer1M);
  const outputCostUsd = (output / 1_000_000) * pricing.outputPer1M;

  const totalCostUsd = inputCostUsd + cachedInputCostUsd + cacheWriteCostUsd + outputCostUsd;
  const totalInputTokens = uncachedInput + cached + cacheWrite;
  const cacheHitRate = totalInputTokens > 0 ? cached / totalInputTokens : 0;

  // Exact dollars saved by hitting prompt cache instead of paying full input rate
  const cacheSavingsUsd = (cached / 1_000_000) * Math.max(0, pricing.inputPer1M - pricing.cachedInputPer1M);

  return {
    model: normalizedModel,
    provider: pricing.provider,
    pricingMatched: matched,
    uncachedInputTokens: uncachedInput,
    cachedInputTokens: cached,
    cacheWriteTokens: cacheWrite,
    totalInputTokens,
    outputTokens: output,
    totalTokens: totalInputTokens + output,
    inputCostUsd: roundUsd(inputCostUsd),
    cachedInputCostUsd: roundUsd(cachedInputCostUsd),
    cacheWriteCostUsd: roundUsd(cacheWriteCostUsd),
    outputCostUsd: roundUsd(outputCostUsd),
    totalCostUsd: roundUsd(totalCostUsd),
    cacheHitRate: Number(cacheHitRate.toFixed(4)),
    cacheSavingsUsd: roundUsd(cacheSavingsUsd),
  };
}

/**
 * Normalize token usage objects from OpenAI, Anthropic, Gemini, or OpenRouter responses.
 *
 * @param {string} providerHint
 * @param {object} responseBody
 * @param {Record<string, string>} [responseHeaders]
 */
export function normalizeUsage(providerHint, responseBody, responseHeaders = {}) {
  const body = responseBody && typeof responseBody === 'object' ? responseBody : {};
  const model = body.model || body.modelVersion || responseHeaders['x-model'] || 'unknown';

  // Anthropic format: usage.input_tokens (uncached), cache_read_input_tokens, cache_creation_input_tokens, output_tokens
  if (
    providerHint === 'anthropic' ||
    (body.usage &&
      ('cache_read_input_tokens' in body.usage ||
        'cache_creation_input_tokens' in body.usage ||
        ('input_tokens' in body.usage && !('prompt_tokens' in body.usage))))
  ) {
    const u = body.usage || {};
    return {
      provider: 'anthropic',
      model,
      inputTokens: Number(u.input_tokens || 0),
      cachedInputTokens: Number(u.cache_read_input_tokens || 0),
      cacheWriteTokens: Number(u.cache_creation_input_tokens || 0),
      outputTokens: Number(u.output_tokens || 0),
      inputIncludesCached: false,
    };
  }

  // Gemini format: usageMetadata
  if (providerHint === 'gemini' || body.usageMetadata) {
    const u = body.usageMetadata || {};
    return {
      provider: 'gemini',
      model,
      inputTokens: Number(u.promptTokenCount || 0),
      cachedInputTokens: Number(u.cachedContentTokenCount || 0),
      cacheWriteTokens: 0,
      outputTokens: Number(u.candidatesTokenCount || 0),
      inputIncludesCached: true,
    };
  }

  // OpenAI / OpenRouter format: usage.prompt_tokens (includes cached), prompt_tokens_details.cached_tokens, completion_tokens
  if (body.usage) {
    const u = body.usage;
    const cached = Number(
      u.prompt_tokens_details?.cached_tokens ??
        u.input_tokens_details?.cached_tokens ??
        0
    );
    const totalPrompt = Number(u.prompt_tokens ?? u.input_tokens ?? 0);
    const completion = Number(u.completion_tokens ?? u.output_tokens ?? 0);
    const detectedProvider =
      providerHint === 'openrouter' || String(model).includes('/') ? 'openrouter' : 'openai';
    return {
      provider: detectedProvider,
      model,
      inputTokens: totalPrompt,
      cachedInputTokens: cached,
      cacheWriteTokens: 0,
      outputTokens: completion,
      inputIncludesCached: true,
    };
  }

  return {
    provider: providerHint || 'unknown',
    model,
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteTokens: 0,
    outputTokens: 0,
    inputIncludesCached: false,
  };
}

function isoDay(ts) {
  return new Date(ts).toISOString().slice(0, 10);
}

function isoMonth(ts) {
  return new Date(ts).toISOString().slice(0, 7);
}

export class CostTracker {
  /**
   * @param {object} [options]
   * @param {string} [options.storagePath] - Optional local JSONL file path for durable telemetry.
   * @param {number} [options.softDailyBudgetUsd=10]
   * @param {number} [options.hardDailyBudgetUsd=25]
   * @param {number} [options.monthlyBudgetUsd=250]
   */
  constructor(options = {}) {
    this.storagePath = options.storagePath ?? null;
    this.softDailyBudgetUsd = options.softDailyBudgetUsd ?? 10;
    this.hardDailyBudgetUsd = options.hardDailyBudgetUsd ?? 25;
    this.monthlyBudgetUsd = options.monthlyBudgetUsd ?? 250;
    this.events = [];

    if (this.storagePath && existsSync(this.storagePath)) {
      this._loadFromDisk();
    }
  }

  _loadFromDisk() {
    const raw = readFileSync(this.storagePath, 'utf8');
    for (const line of raw.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        this.events.push(JSON.parse(trimmed));
      } catch {
        // Ignore corrupt/partial trailing lines
      }
    }
  }

  _appendToDisk(event) {
    if (!this.storagePath) return;
    mkdirSync(dirname(this.storagePath), { recursive: true });
    appendFileSync(this.storagePath, `${JSON.stringify(event)}\n`, 'utf8');
  }

  /**
   * Record a privacy-safe AI usage event (no prompts or responses stored).
   */
  recordEvent({
    timestamp = new Date().toISOString(),
    repo = 'default',
    provider,
    model,
    inputTokens = 0,
    cachedInputTokens = 0,
    cacheWriteTokens = 0,
    outputTokens = 0,
    inputIncludesCached = false,
    redactedCount = 0,
    redactedRules = {},
    blocked = false,
    status = 'allowed',
  }) {
    const cost = calculateCost({
      model,
      inputTokens,
      cachedInputTokens,
      cacheWriteTokens,
      outputTokens,
      inputIncludesCached,
    });

    const event = {
      timestamp,
      repo,
      provider: provider || cost.provider,
      model: cost.model,
      uncachedInputTokens: cost.uncachedInputTokens,
      cachedInputTokens: cost.cachedInputTokens,
      cacheWriteTokens: cost.cacheWriteTokens,
      totalInputTokens: cost.totalInputTokens,
      outputTokens: cost.outputTokens,
      totalCostUsd: cost.totalCostUsd,
      cacheHitRate: cost.cacheHitRate,
      cacheSavingsUsd: cost.cacheSavingsUsd,
      redactedCount,
      redactedRules,
      blocked,
      status,
    };

    this.events.push(event);
    this._appendToDisk(event);
    return event;
  }

  getEvents({ repo, since, until } = {}) {
    return this.events.filter((ev) => {
      if (repo && ev.repo !== repo) return false;
      if (since && ev.timestamp < since) return false;
      if (until && ev.timestamp > until) return false;
      return true;
    });
  }

  /**
   * Summarize daily & monthly spend, cache efficiency, breakdowns by repo & model, and budget alerts.
   */
  getSummary({ now = new Date(), repo } = {}) {
    const today = isoDay(now);
    const month = isoMonth(now);

    const filtered = repo ? this.events.filter((e) => e.repo === repo) : this.events;

    let dailySpendUsd = 0;
    let monthlySpendUsd = 0;
    let totalSpendUsd = 0;
    let totalCacheSavingsUsd = 0;
    let totalInputTokens = 0;
    let totalCachedInputTokens = 0;
    let totalOutputTokens = 0;
    let totalRedactions = 0;
    let totalBlocked = 0;

    const byRepo = {};
    const byModel = {};

    for (const ev of filtered) {
      const evDay = isoDay(ev.timestamp);
      const evMonth = isoMonth(ev.timestamp);

      totalSpendUsd += ev.totalCostUsd || 0;
      totalCacheSavingsUsd += ev.cacheSavingsUsd || 0;
      totalInputTokens += ev.totalInputTokens || 0;
      totalCachedInputTokens += ev.cachedInputTokens || 0;
      totalOutputTokens += ev.outputTokens || 0;
      totalRedactions += ev.redactedCount || 0;
      if (ev.blocked) totalBlocked += 1;

      if (evDay === today) dailySpendUsd += ev.totalCostUsd || 0;
      if (evMonth === month) monthlySpendUsd += ev.totalCostUsd || 0;

      // By repo
      if (!byRepo[ev.repo]) {
        byRepo[ev.repo] = {
          requests: 0,
          dailySpendUsd: 0,
          monthlySpendUsd: 0,
          totalSpendUsd: 0,
          cacheSavingsUsd: 0,
        };
      }
      byRepo[ev.repo].requests += 1;
      byRepo[ev.repo].totalSpendUsd = roundUsd(byRepo[ev.repo].totalSpendUsd + (ev.totalCostUsd || 0));
      byRepo[ev.repo].cacheSavingsUsd = roundUsd(byRepo[ev.repo].cacheSavingsUsd + (ev.cacheSavingsUsd || 0));
      if (evDay === today) byRepo[ev.repo].dailySpendUsd = roundUsd(byRepo[ev.repo].dailySpendUsd + (ev.totalCostUsd || 0));
      if (evMonth === month) byRepo[ev.repo].monthlySpendUsd = roundUsd(byRepo[ev.repo].monthlySpendUsd + (ev.totalCostUsd || 0));

      // By model
      if (!byModel[ev.model]) {
        byModel[ev.model] = {
          provider: ev.provider,
          requests: 0,
          inputTokens: 0,
          cachedInputTokens: 0,
          outputTokens: 0,
          spendUsd: 0,
          cacheSavingsUsd: 0,
          cacheHitRate: 0,
        };
      }
      const m = byModel[ev.model];
      m.requests += 1;
      m.inputTokens += ev.totalInputTokens || 0;
      m.cachedInputTokens += ev.cachedInputTokens || 0;
      m.outputTokens += ev.outputTokens || 0;
      m.spendUsd = roundUsd(m.spendUsd + (ev.totalCostUsd || 0));
      m.cacheSavingsUsd = roundUsd(m.cacheSavingsUsd + (ev.cacheSavingsUsd || 0));
      m.cacheHitRate = m.inputTokens > 0 ? Number((m.cachedInputTokens / m.inputTokens).toFixed(4)) : 0;
    }

    const overallCacheHitRate =
      totalInputTokens > 0 ? Number((totalCachedInputTokens / totalInputTokens).toFixed(4)) : 0;

    const alerts = this.evaluateBudgetAlerts({
      dailySpendUsd: roundUsd(dailySpendUsd),
      monthlySpendUsd: roundUsd(monthlySpendUsd),
    });

    const summary = {
      date: today,
      month,
      requestCount: filtered.length,
      dailySpendUsd: roundUsd(dailySpendUsd),
      monthlySpendUsd: roundUsd(monthlySpendUsd),
      totalSpendUsd: roundUsd(totalSpendUsd),
      totalCacheSavingsUsd: roundUsd(totalCacheSavingsUsd),
      totalInputTokens,
      totalCachedInputTokens,
      totalOutputTokens,
      overallCacheHitRate,
      totalRedactions,
      totalBlocked,
      byRepo,
      byModel,
      alerts,
    };

    summary.recommendations = this.getCacheEfficiencyRecommendations(summary);
    return summary;
  }

  evaluateBudgetAlerts({ dailySpendUsd, monthlySpendUsd }) {
    const alerts = [];
    let level = 'ok';

    if (this.hardDailyBudgetUsd > 0 && dailySpendUsd >= this.hardDailyBudgetUsd) {
      level = 'hard_exceeded';
      alerts.push({
        level: 'hard_exceeded',
        scope: 'daily',
        spendUsd: dailySpendUsd,
        limitUsd: this.hardDailyBudgetUsd,
        message: `Hard daily AI budget cap reached ($${dailySpendUsd.toFixed(2)} / $${this.hardDailyBudgetUsd.toFixed(2)}).`,
      });
    } else if (this.softDailyBudgetUsd > 0 && dailySpendUsd >= this.softDailyBudgetUsd) {
      level = 'soft_warning';
      alerts.push({
        level: 'soft_warning',
        scope: 'daily',
        spendUsd: dailySpendUsd,
        limitUsd: this.softDailyBudgetUsd,
        message: `Soft daily AI budget alert ($${dailySpendUsd.toFixed(2)} / $${this.softDailyBudgetUsd.toFixed(2)}).`,
      });
    }

    if (this.monthlyBudgetUsd > 0 && monthlySpendUsd >= this.monthlyBudgetUsd) {
      if (level === 'ok') level = 'monthly_exceeded';
      alerts.push({
        level: 'monthly_exceeded',
        scope: 'monthly',
        spendUsd: monthlySpendUsd,
        limitUsd: this.monthlyBudgetUsd,
        message: `Monthly AI budget cap reached ($${monthlySpendUsd.toFixed(2)} / $${this.monthlyBudgetUsd.toFixed(2)}).`,
      });
    }

    return { level, items: alerts };
  }

  getCacheEfficiencyRecommendations(summary) {
    const recs = [];

    if (summary.totalInputTokens >= 20_000 && summary.overallCacheHitRate < 0.35) {
      const potentialSavings = roundUsd(
        ((summary.totalInputTokens - summary.totalCachedInputTokens) / 1_000_000) * 1.5
      );
      recs.push({
        code: 'LOW_PROMPT_CACHE_HIT_RATE',
        severity: 'high',
        message: `Prompt cache hit rate is ${(summary.overallCacheHitRate * 100).toFixed(1)}%. Pin stable system instructions and repo context at the top of prompts to avoid cache busting (est. savings ~$${potentialSavings.toFixed(2)}).`,
      });
    }

    for (const [model, stats] of Object.entries(summary.byModel)) {
      if (
        (model.includes('opus') || model === 'o3') &&
        stats.requests >= 5 &&
        stats.spendUsd >= 5
      ) {
        recs.push({
          code: 'HIGH_TIER_MODEL_OPTIMIZATION',
          severity: 'medium',
          model,
          message: `${model} accounts for $${stats.spendUsd.toFixed(2)} across ${stats.requests} calls. Route routine edits/linting to claude-sonnet-4-6, gpt-5-mini, or gemini-3-flash to cut spend by 60–80%.`,
        });
      }
      if (stats.inputTokens >= 15_000 && stats.cacheHitRate === 0) {
        recs.push({
          code: 'CACHE_NOT_ENABLED',
          severity: 'medium',
          model,
          message: `Zero cached input tokens detected on ${model}. Enable prompt caching (e.g., Anthropic cache_control breakpoints or stable OpenAI/Gemini prefixes).`,
        });
      }
    }

    return recs;
  }
}
