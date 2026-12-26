# TokenGuard IDE

**Local AI Token Budget, Prompt-Secret & PII Firewall, and SOC 2 / ISO 42001 AI-Commit Provenance** for VS Code, Cursor, Windsurf, VSCodium, and Antigravity.

- **100% Local Prompt Firewall (`127.0.0.1:4199`)**: Redacts or blocks OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, JWTs, PEM private keys, database URLs, `.env` secrets, emails, SSNs, and high-entropy tokens before they reach external LLM APIs.
- **Live Token Cost & Prompt-Cache Metering**: Late-2026 pricing across Claude, OpenAI, Gemini, and OpenRouter with exact cache-hit % and dollars saved.
- **SOC 2 & ISO 42001 Audit Reports**: Zero-code CSV/JSON compliance exports and Git commit provenance trailers.

## Quick Start (Free Solo Tier)

1. Install **TokenGuard IDE** in VS Code, Cursor, Windsurf, VSCodium, or Antigravity.
2. Run **`TokenGuard: Start Local Proxy`** (listens only on `127.0.0.1:4199`).
3. Point your AI coding client / BYOK provider base URL to `http://127.0.0.1:4199` — secrets are redacted locally and real-time spend + cache-hit savings appear immediately in your status bar.

## Plans & Instant Self-Serve Team Licensing

| Plan | Price | Seats | What's Included | Action |
| :--- | :---: | :---: | :--- | :--- |
| **Solo** | **Free** | 1 dev | Local prompt-secret/PII firewall, live token & cache-hit meter, workspace secret scanner | Included automatically |
| **Team** | **\$59 / mo** | Up to 10 devs | Everything in Solo + Git `AI-Assisted` commit trailers, tamper-evident SOC 2 / ISO 42001 CSV/JSON exports, privacy-safe team rollups | [Get Team License →](https://buy.stripe.com/28E7sN0Pk5j99uldkrdfG00) |
| **Org** | **\$149 / mo** | Up to 40 devs | Everything in Team + organization-wide multi-repo rollups & seat management | [Get Org License →](https://buy.stripe.com/3cIaEZ2XsaDt0XPgwDdfG01) |

*Instant delivery: right after Stripe checkout, your `TG-TEAM-...` / `TG-ORG-...` license key is displayed immediately for 1-click copy. Run **`TokenGuard: Activate Team License`** in your IDE to activate.*

## Commands

- `TokenGuard: Start Local Proxy`
- `TokenGuard: Stop Local Proxy`
- `TokenGuard: Export SOC 2 Audit Report`
- `TokenGuard: Scan Workspace for Secrets`
- `TokenGuard: Activate Team License`
- `TokenGuard: Generate AI Commit Trailers`

## Zero-Code Privacy Guarantee

Zero source code, prompts, diffs, or raw secrets are ever transmitted to TokenGuard servers. Team audit rollups enforce strict server-side validation (`HTTP 422`) rejecting any payload containing code or secrets.
