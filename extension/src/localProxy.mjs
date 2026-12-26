import http from 'node:http';
import { scanAndRedactJson } from './secretFirewall.mjs';
import { CostTracker, normalizeUsage } from './costTracker.mjs';

export const DEFAULT_PROXY_HOST = '127.0.0.1';
export const DEFAULT_PROXY_PORT = 4199;

const DEFAULT_UPSTREAMS = {
  openai: 'https://api.openai.com',
  anthropic: 'https://api.anthropic.com',
  openrouter: 'https://openrouter.ai',
  gemini: 'https://generativelanguage.googleapis.com',
};

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
  'accept-encoding',
]);

function readRequestBody(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request payload exceeds 10MB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'x-tokenguard-proxy': 'active',
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Determine upstream base URL, target path, and provider hint from request path and headers.
 */
export function resolveUpstreamRoute(reqUrl, headers, config) {
  const upstreams = { ...DEFAULT_UPSTREAMS, ...(config.upstreams || {}) };
  const normalizedDefault = (config.defaultUpstream || '').replace(/\/+$/, '');
  const hasCustomGateway =
    Boolean(normalizedDefault) && normalizedDefault !== DEFAULT_UPSTREAMS.openai;

  const pickUpstream = (provider) => {
    if (config.upstreams && config.upstreams[provider]) {
      return config.upstreams[provider].replace(/\/+$/, '');
    }
    if (hasCustomGateway) {
      return normalizedDefault;
    }
    return upstreams[provider].replace(/\/+$/, '');
  };

  // Explicit route prefixes: /openai/..., /anthropic/..., /openrouter/..., /gemini/...
  for (const [provider, base] of Object.entries(upstreams)) {
    const prefix = `/${provider}/`;
    if (reqUrl.startsWith(prefix)) {
      return {
        provider,
        baseUrl: base.replace(/\/+$/, ''),
        targetPath: reqUrl.slice(provider.length + 1),
      };
    }
  }

  // Anthropic detection via header or /v1/messages path
  if (headers['anthropic-version'] || reqUrl.startsWith('/v1/messages')) {
    return {
      provider: 'anthropic',
      baseUrl: pickUpstream('anthropic'),
      targetPath: reqUrl,
    };
  }

  // OpenRouter detection via /api/v1/ path
  if (reqUrl.startsWith('/api/v1/')) {
    return {
      provider: 'openrouter',
      baseUrl: pickUpstream('openrouter'),
      targetPath: reqUrl,
    };
  }

  // Gemini detection
  if (reqUrl.includes(':generateContent') || reqUrl.includes(':streamGenerateContent')) {
    return {
      provider: 'gemini',
      baseUrl: pickUpstream('gemini'),
      targetPath: reqUrl,
    };
  }

  // Default OpenAI-compatible route
  return {
    provider: 'openai',
    baseUrl: (normalizedDefault || upstreams.openai).replace(/\/+$/, ''),
    targetPath: reqUrl,
  };
}

/**
 * Extract usage JSON from SSE stream text if the upstream streamed chunks.
 */
function parseUsageFromSse(sseText, fallbackModel) {
  let model = fallbackModel || 'unknown';
  let inputTokens = 0;
  let cachedInputTokens = 0;
  let cacheWriteTokens = 0;
  let outputTokens = 0;
  let isAnthropic = false;
  let foundUsage = false;

  for (const rawLine of sseText.split('\n')) {
    const line = rawLine.trim();
    if (!line.startsWith('data:')) continue;
    const dataStr = line.slice(5).trim();
    if (!dataStr || dataStr === '[DONE]') continue;
    try {
      const evt = JSON.parse(dataStr);
      if (evt.model) model = evt.model;
      if (evt.message?.model) model = evt.message.model;

      // Anthropic SSE events
      if (evt.type === 'message_start' && evt.message?.usage) {
        isAnthropic = true;
        foundUsage = true;
        inputTokens = Number(evt.message.usage.input_tokens || 0);
        cachedInputTokens = Number(evt.message.usage.cache_read_input_tokens || 0);
        cacheWriteTokens = Number(evt.message.usage.cache_creation_input_tokens || 0);
      } else if (evt.type === 'message_delta' && evt.usage) {
        isAnthropic = true;
        foundUsage = true;
        outputTokens = Number(evt.usage.output_tokens || outputTokens);
      } else if (evt.usage) {
        foundUsage = true;
        return { model, usage: evt.usage };
      } else if (evt.usageMetadata) {
        foundUsage = true;
        return { model, usageMetadata: evt.usageMetadata };
      }
    } catch {
      // Ignore non-JSON SSE lines
    }
  }

  if (!foundUsage) return null;
  if (isAnthropic) {
    return {
      model,
      usage: {
        input_tokens: inputTokens,
        cache_read_input_tokens: cachedInputTokens,
        cache_creation_input_tokens: cacheWriteTokens,
        output_tokens: outputTokens,
      },
    };
  }
  return null;
}

export class LocalProxy {
  /**
   * @param {object} [options]
   * @param {string} [options.host='127.0.0.1']
   * @param {number} [options.port=4199]
   * @param {'redact'|'block'} [options.mode='redact']
   * @param {string} [options.repo='default']
   * @param {string} [options.defaultUpstream]
   * @param {Record<string, string>} [options.upstreams]
   * @param {CostTracker} [options.costTracker]
   * @param {object} [options.firewallOptions]
   * @param {boolean} [options.blockOnHardCap=false]
   * @param {number} [options.upstreamTimeoutMs=60000]
   * @param {(event: object) => void} [options.onEvent]
   */
  constructor(options = {}) {
    const host = options.host ?? DEFAULT_PROXY_HOST;
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
      throw new Error(`TokenGuard LocalProxy must bind strictly to loopback (127.0.0.1), received: ${host}`);
    }

    this.host = host;
    this.port = options.port ?? DEFAULT_PROXY_PORT;
    this.mode = options.mode ?? 'redact';
    this.repo = options.repo ?? 'default';
    this.defaultUpstream = options.defaultUpstream ?? null;
    this.upstreams = options.upstreams ?? {};
    this.costTracker = options.costTracker ?? new CostTracker();
    this.firewallOptions = options.firewallOptions ?? {};
    this.blockOnHardCap = options.blockOnHardCap ?? false;
    this.upstreamTimeoutMs = options.upstreamTimeoutMs ?? 60_000;
    this.onEvent = options.onEvent ?? null;
    this.server = null;
    this.boundPort = null;
  }

  async start() {
    if (this.server) return this.getAddress();

    this.server = http.createServer((req, res) => {
      this._handleRequest(req, res).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 502, {
            error: {
              type: 'tokenguard_proxy_error',
              message: err?.message || 'Unexpected proxy failure',
            },
          });
        }
      });
    });

    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.port, this.host, () => {
        const addr = this.server.address();
        this.boundPort = typeof addr === 'object' && addr ? addr.port : this.port;
        resolve();
      });
    });

    return this.getAddress();
  }

  async stop() {
    if (!this.server) return;
    await new Promise((resolve, reject) => {
      this.server.close((err) => (err ? reject(err) : resolve()));
    });
    this.server = null;
    this.boundPort = null;
  }

  getAddress() {
    return {
      host: this.host,
      port: this.boundPort ?? this.port,
      url: `http://${this.host}:${this.boundPort ?? this.port}`,
    };
  }

  async _handleRequest(req, res) {
    const reqUrl = req.url || '/';

    // Loopback health & telemetry inspection endpoints
    if (req.method === 'GET' && reqUrl === '/_tokenguard/health') {
      return sendJson(res, 200, {
        ok: true,
        mode: this.mode,
        host: this.host,
        port: this.boundPort,
      });
    }

    if (req.method === 'GET' && reqUrl === '/_tokenguard/stats') {
      return sendJson(res, 200, this.costTracker.getSummary());
    }

    const repo = String(req.headers['x-tokenguard-repo'] || this.repo);
    const route = resolveUpstreamRoute(reqUrl, req.headers, {
      defaultUpstream: this.defaultUpstream,
      upstreams: this.upstreams,
    });

    // Enforce hard daily budget cap before forwarding if enabled
    if (this.blockOnHardCap) {
      const summary = this.costTracker.getSummary();
      if (summary.alerts.level === 'hard_exceeded') {
        const recorded = this.costTracker.recordEvent({
          repo,
          provider: route.provider,
          model: 'budget-blocked',
          blocked: true,
          status: 'budget_blocked',
        });
        this.onEvent?.(recorded);
        return sendJson(res, 429, {
          error: {
            type: 'tokenguard_budget_exceeded',
            message: summary.alerts.items[0]?.message || 'Hard daily AI budget cap reached.',
            dailySpendUsd: summary.dailySpendUsd,
            hardDailyBudgetUsd: this.costTracker.hardDailyBudgetUsd,
          },
        });
      }
    }

    let rawBody = Buffer.alloc(0);
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      rawBody = await readRequestBody(req);
    }

    let forwardBody = rawBody;
    let requestModel = 'unknown';
    let redactedCount = 0;
    let redactedRules = {};

    const contentType = String(req.headers['content-type'] || '');
    if (rawBody.length > 0 && contentType.includes('application/json')) {
      let parsed;
      try {
        parsed = JSON.parse(rawBody.toString('utf8'));
      } catch {
        return sendJson(res, 400, {
          error: { type: 'invalid_json', message: 'Request body is not valid JSON' },
        });
      }

      if (parsed && typeof parsed.model === 'string') {
        requestModel = parsed.model;
      }

      const scan = scanAndRedactJson(parsed, this.firewallOptions);
      redactedCount = scan.findings.length;
      redactedRules = scan.countsByRule;

      if (scan.hasSecrets && this.mode === 'block') {
        const recorded = this.costTracker.recordEvent({
          repo,
          provider: route.provider,
          model: requestModel,
          redactedCount,
          redactedRules,
          blocked: true,
          status: 'secret_blocked',
        });
        this.onEvent?.(recorded);

        return sendJson(
          res,
          403,
          {
            error: {
              type: 'tokenguard_secret_blocked',
              message: `Outbound AI prompt blocked by TokenGuard strict firewall (${redactedCount} secret/PII finding(s)).`,
              findingCount: redactedCount,
              rules: redactedRules,
            },
          },
          { 'x-tokenguard-redacted-count': String(redactedCount) }
        );
      }

      if (scan.hasSecrets) {
        forwardBody = Buffer.from(JSON.stringify(scan.redactedPayload), 'utf8');
      }
    }

    // Build clean upstream headers
    const upstreamHeaders = {};
    for (const [key, value] of Object.entries(req.headers)) {
      const lower = key.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower)) continue;
      if (lower.startsWith('x-tokenguard-')) continue;
      if (value !== undefined) {
        upstreamHeaders[lower] = Array.isArray(value) ? value.join(', ') : String(value);
      }
    }

    const targetUrl = `${route.baseUrl}${route.targetPath}`;
    const upstreamResponse = await fetch(targetUrl, {
      method: req.method,
      headers: upstreamHeaders,
      body: req.method === 'GET' || req.method === 'HEAD' ? undefined : forwardBody,
      signal: AbortSignal.timeout(this.upstreamTimeoutMs),
    });

    const respBuffer = Buffer.from(await upstreamResponse.arrayBuffer());
    const respHeadersObj = {};
    upstreamResponse.headers.forEach((v, k) => {
      const lower = k.toLowerCase();
      if (!HOP_BY_HOP_HEADERS.has(lower) && lower !== 'content-encoding') {
        respHeadersObj[lower] = v;
      }
    });

    const respContentType = respHeadersObj['content-type'] || '';
    let parsedRespBody = null;
    if (respContentType.includes('application/json')) {
      try {
        parsedRespBody = JSON.parse(respBuffer.toString('utf8'));
      } catch {
        parsedRespBody = null;
      }
    } else if (respContentType.includes('text/event-stream')) {
      parsedRespBody = parseUsageFromSse(respBuffer.toString('utf8'), requestModel);
    }

    const usage = normalizeUsage(route.provider, parsedRespBody, respHeadersObj);
    if (usage.model === 'unknown' && requestModel !== 'unknown') {
      usage.model = requestModel;
    }

    const recorded = this.costTracker.recordEvent({
      repo,
      provider: usage.provider || route.provider,
      model: usage.model,
      inputTokens: usage.inputTokens,
      cachedInputTokens: usage.cachedInputTokens,
      cacheWriteTokens: usage.cacheWriteTokens,
      outputTokens: usage.outputTokens,
      inputIncludesCached: usage.inputIncludesCached,
      redactedCount,
      redactedRules,
      blocked: false,
      status: redactedCount > 0 ? 'redacted' : 'clean',
    });
    this.onEvent?.(recorded);

    res.writeHead(upstreamResponse.status, {
      ...respHeadersObj,
      'content-length': respBuffer.length,
      'x-tokenguard-proxy': 'active',
      'x-tokenguard-redacted-count': String(redactedCount),
      'x-tokenguard-cost-usd': recorded.totalCostUsd.toFixed(6),
      'x-tokenguard-cache-hit-pct': (recorded.cacheHitRate * 100).toFixed(1),
    });
    res.end(respBuffer);
  }
}
