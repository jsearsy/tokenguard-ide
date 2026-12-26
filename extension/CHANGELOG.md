# Changelog

All notable changes to **TokenGuard IDE** are documented in this file.

## [1.1.0] - 2026-12-26

### Added
- **AI Instruction Bloat & ICM Architecture Advisor (`TokenGuard: Audit AI Instruction Bloat & ICM Architecture`):** Scans `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.cursor/rules/*.mdc`, and `.github/copilot-instructions.md` (zero-dep, symlink-safe, 512 KB cap) for >4 KB bloat and repeated 60+ char rules, estimates monthly uncached input spend, and outputs actionable **ICM (Instruction & Context Modularization)** recommendations (`< 2 KB` root router, canonical policy shims, progressive-disclosure `SKILL.md` modules, and 3-task matched A/B token verification) to `.tokenguard/reports/icm-audit.md`.

## [1.0.2] - 2026-12-26

### Fixed
- **Multi-provider local proxy routing:** Auto-detected Anthropic (`/v1/messages`), OpenRouter (`/api/v1/`), and Gemini (`:generateContent`) requests now route to their native provider upstreams even when `tokenguard.proxy.defaultUpstream` is left at the default OpenAI URL.
- **Seamless subscription renewals:** Cloudflare Worker license verification now honors renewed KV expiration and issues silently refreshed keys so active developers are never locked out after renewal.
- **Offline resilience:** Added a 7-day offline grace window for previously valid Team/Org licenses when the license server is unreachable.
- **Default license server fallback:** Updated internal code fallback URL to match the live Cloudflare Worker endpoint.

### Added
- **Quick Setup command (`TokenGuard: Copy AI Client Quick-Setup Snippet`):** One-click clipboard snippet configuring `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `OPENROUTER_BASE_URL`, and `GEMINI_API_BASE_URL`.

## [1.0.1] - 2026-12-26

### Added
- Official TokenGuard IDE marketplace icon (`media/icon.png`) and `#0F172A` dark gallery banner theme.
- Bundled MIT `LICENSE` and `CHANGELOG.md` inside the VSIX package.
- Direct GitHub Issues Q&A link in extension marketplace metadata.

### Changed
- Upgraded GitHub Actions dual-publish workflow to Node 24-native action releases.

## [1.0.0] - 2026-12-26

### Added
- Initial public release on Visual Studio Code Marketplace and Open VSX Registry.
- 100% local loopback prompt-secret & PII firewall proxy (`127.0.0.1:4199`) with deterministic redaction and strict block mode.
- Real-time AI token cost and prompt-cache hit metering across Claude, OpenAI, Gemini, and OpenRouter.
- Workspace secret scanner and Git `AI-Assisted` commit provenance trailer generator.
- Tamper-evident SOC 2 & ISO 42001 CSV/JSON audit report exports with zero-code privacy enforcement.
- Instant self-serve Team (10 seats) and Org (40 seats) licensing via Stripe + Cloudflare Workers.
