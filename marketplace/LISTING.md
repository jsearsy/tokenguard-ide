# TokenGuard IDE — AI Token Budget, Local Prompt-Secret Firewall & SOC 2 Provenance

**Stop leaking API keys to LLMs, slash wasted prompt-cache spend, and ship audit-ready SOC 2 / ISO 42001 AI-commit provenance — 100% locally across VS Code, Cursor, Windsurf, VSCodium, and Antigravity.**

> **Strict Zero-Code Privacy Guarantee:** TokenGuard runs entirely on `127.0.0.1` inside your developer workstation. **Zero source code, zero prompts, zero diffs, and zero raw secrets ever leave your machine** — even on Team/Org plans.

---

## Why Engineering Teams Install TokenGuard IDE

1. **Local Prompt-Secret & PII Firewall (`127.0.0.1:4199`)**
   - Intercepts outbound OpenAI, Anthropic, Gemini, and OpenRouter JSON requests locally before they leave your laptop.
   - Detects & deterministically redacts (`[REDACTED:STRIPE_LIVE_KEY]`, `[REDACTED:AWS_ACCESS_KEY]`, etc.) — or hard-blocks (`HTTP 403`) in strict mode:
     - OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), AWS (`AKIA...`, `AWS_SECRET_ACCESS_KEY`), GitHub (`ghp_...`, `github_pat_...`), Stripe (`sk_live_...`, `rk_live_...`, `whsec_...`), Slack (`xox...`)
     - RSA/EC/OpenSSH Private Keys, JWTs, Postgres/MySQL/MongoDB/Redis connection strings with credentials, `.env` secret assignments
     - PII (emails, US SSNs) + **Shannon Entropy Detector** for unlabelled high-entropy secrets
   - Real-time inline editor warnings as you type or paste secrets.

2. **Multi-Provider AI Cost & Prompt-Cache Telemetry**
   - Live status-bar widget (`TG $4.12 | Cache 74%`) tracking daily and monthly spend across **Claude (Opus/Sonnet/Haiku)**, **OpenAI (GPT-5/4.1/o3/o4-mini)**, **Gemini (2.5/3 Pro & Flash)**, and **OpenRouter**.
   - Separately meters **uncached input**, **cached input**, **cache writes**, and **output tokens** — showing exact **cache-hit %** and **dollars saved** from prompt caching.
   - Configurable soft daily warnings and optional hard daily caps (`HTTP 429`), plus automated cache-efficiency & model-routing recommendations.

3. **One-Click SOC 2 & ISO/IEC 42001 AI-Commit Provenance**
   - Generates privacy-safe Git commit trailers (`AI-Assisted`, `AI-Secret-Scan`, `AI-Session-Cost-USD`, `AI-Cache-Hit-Rate`).
   - Exports tamper-evident (SHA-256 checksummed) **SOC 2 (CC6.1, CC7.2, CC8.1)** and **ISO/IEC 42001 (A.6.2, A.8.4, A.9.3)** CSV & JSON compliance reports containing **strictly sanitized metadata and zero source code**.

---

## Pricing

| Feature | Solo Free | Team (\$59/mo) | Org (\$149/mo) |
| :--- | :---: | :---: | :---: |
| Seats included | 1 dev | Up to 10 devs | Up to 40 devs |
| Local Prompt-Secret & PII Firewall + Shannon Entropy | Included | Included | Included |
| Local `127.0.0.1` AI Loopback Proxy (Redact & Strict Block) | Included | Included | Included |
| Multi-Provider Cost & Prompt-Cache Telemetry | Included | Included | Included |
| Git AI-Commit Provenance Trailers | Included | Included | Included |
| SOC 2 & ISO 42001 CSV/JSON Audit Reports | Local preview | Full org export | Full org export |
| Privacy-Safe Team Spend & Redaction Rollups | — | Included | Included |
| Multi-IDE Dual Distribution (VS Code + Open VSX) | Included | Included | Included |
| Offline-Verifiable HMAC License Keys | — | Included | Included |

---

## Supported IDEs & AI Tools

Works seamlessly on **VS Code**, **Cursor**, **Windsurf**, **VSCodium**, and **Antigravity**. Point any OpenAI-, Anthropic-, Gemini-, or OpenRouter-compatible client or IDE agent base URL at `http://127.0.0.1:4199`.

## Privacy Guarantee

- **Local-First Architecture:** The proxy binds strictly to `127.0.0.1` and rejects external network bindings.
- **Zero Egress of Code or Prompts:** Telemetry stored in `.tokenguard/events.jsonl` and optional Team audit rollups contain only numeric token counts, model names, anonymized repo hashes, USD totals, and redaction rule counts.
- **Server-Side Rejection Guard:** Even if a client attempts to send source code, diffs, prompts, or credentials to `/v1/audit/rollup`, the Cloudflare Worker enforces a strict schema & secret scanner that rejects the payload with `HTTP 422`.

## Search Keywords / Store Metadata

- **Category:** AI, Linters, Security
- **Primary Keywords:** AI token cost tracker, prompt cache calculator, LLM secret scanner, prevent API key leak Cursor, SOC 2 AI compliance, ISO 42001 AI provenance, Open VSX AI security, local LLM proxy firewall
