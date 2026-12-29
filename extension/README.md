# TokenGuard IDE

**Zero-Egress AI Firewall (`<25ms` Native `PreToolUse` Hook + Local Proxy), MCP Rug-Pull Guard, Token Cost Meter & SOC 2 / ISO 42001 Provenance** for VS Code, Cursor, Windsurf, VSCodium, and Antigravity.

Modern LLM APIs increasingly apply default 30-day data retention unless enterprise Zero-Data-Retention (ZDR) agreements are approved. TokenGuard IDE redacts secrets and PII **locally on your workstation** before prompts, shell commands, or MCP tool payloads ever leave your machine.

- **Zero-Proxy `<25ms` Native `PreToolUse` Gate (Claude Code & Cursor):** Deterministic local CLI (`tokenguard-hook`) blocking secret exfiltration, poisoned rulefiles (`CLAUDE.md`, `.cursorrules`, `AGENTS.md`), and `AGPL`/`SSPL`/`BSL`/`MITNC-1.0` package installs before execution—no proxy rewiring required.
- **`mcp-lock.json` SHA-256 Rug-Pull Guard:** Pin your MCP server configs and tool definitions offline and catch hidden prompt-injection or schema mutations.
- **100% Local Prompt Firewall (`127.0.0.1:4199`) & Cost/Cache Meter:** Optional loopback proxy tracking real-time USD spend, prompt-cache hit rates, and hard daily caps across Claude, OpenAI, Gemini, and OpenRouter.
- **Tamper-Evident `HA-EVIDENCE-v1` & SOC 2 / ISO 42001 Exports:** Zero-code CSV/JSON compliance bundles and Git `AI-Assisted` commit trailers ready for external auditors or Atlassian Forge (`AuditProof`).

## 60-Second Quick Start (Zero Proxy Rewiring Required)

1. Install **TokenGuard IDE** from VS Code Marketplace or Open VSX (Cursor / Windsurf / VSCodium / Antigravity).
2. Run **`TokenGuard: Scan Workspace for Secrets`** to catch exposed keys or PII immediately.
3. Run **`TokenGuard: Run 5-Second Local Firewall Self-Test`** to verify local secret redaction and `<25ms` AGPL blocking (0 bytes leave your machine).
4. Run **`TokenGuard: Copy Zero-Proxy PreToolUse Hook Setup`** and paste into `.claude/settings.json` (or run **`TokenGuard: Start Local Proxy`** if you want loopback spend metering on `127.0.0.1:4199`).

## Plans & Offline Ed25519 Licensing (`HA1.*` via Paddle Merchant of Record)

| Plan | Price | Seats | What's Included | Availability |
| :--- | :---: | :---: | :--- | :--- |
| **Solo** | **Free (MIT)** | 1 dev | Local workspace secret scanner, `<25ms` `PreToolUse` secret/rulefile/AGPL gate, `mcp-lock.json` pinning, loopback proxy & spend meter | Included automatically |
| **Solo Pro** | **$29 / yr** | 1 dev | Signed offline `HA-POLICY-SIG-v1` threat/license feeds + `HA-EVIDENCE-v1` compliance receipt exports | Paddle MoR checkout opens Jan 3, 2027 |
| **Team** | **$49 / mo** | Up to 10 devs | Everything in Pro + cross-IDE policy packs, SOC 2 / ISO 42001 CSV/JSON exports, and `AuditProof` Jira/Confluence bridge | Paddle MoR checkout opens Jan 3, 2027 |
| **Org** | **$149 / mo** | Up to 40 devs | Everything in Team + organization allowlists, multi-repo rollups, and priority support | Paddle MoR checkout opens Jan 3, 2027 |

*100% offline activation: paid plans issue a cryptographically signed `HA1.*` Ed25519 license key verified right inside your IDE with zero account and zero server check-ins. For team inquiries, contact `support@hypnoticassembly.com` (never send secrets or source code).*

## Commands

- `TokenGuard: Scan Workspace for Secrets`
- `TokenGuard: Run 5-Second Local Firewall Self-Test`
- `TokenGuard: Copy Zero-Proxy PreToolUse Hook Setup (Claude Code / Cursor)`
- `TokenGuard: Audit AI Instruction Bloat & ICM Architecture`
- `TokenGuard: Start Local Proxy` / `Stop Local Proxy`
- `TokenGuard: Copy AI Client Quick-Setup Snippet`
- `TokenGuard: Export SOC 2 Audit Report`
- `TokenGuard: Generate AI Commit Trailers`
- `TokenGuard: Activate Team License`

## Zero-Code Privacy Guarantee

TokenGuard IDE runs 100% locally by default with zero telemetry, zero remote CDNs, and zero code egress. Optional self-hosted team audit rollups enforce strict `HTTP 422` validation rejecting any payload containing source code or raw secrets.
