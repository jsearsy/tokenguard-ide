# TokenGuard IDE

Zero-egress **AI Firewall (`<25ms` Native `PreToolUse` Hook + Local Loopback Proxy)**, **`mcp-lock.json` Rug-Pull Guard**, **Token Cost & Prompt-Cache Meter**, and **SOC 2 / ISO 42001 AI-Commit Provenance** for **VS Code**, **Cursor**, **Windsurf**, **VSCodium**, and **Antigravity** (dual-published to **VS Code Marketplace** and **Open VSX Registry**).

## Highlights (v1.2.0)

- **Zero-Proxy `<25ms` Native `PreToolUse` Gate (`tokenguard-hook`):** Deterministic local hook for Claude Code and Cursor blocking secret exfiltration, poisoned rulefiles (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`), and `AGPL`/`SSPL`/`BSL`/`MITNC-1.0` installs before execution without rewiring any proxy URL.
- **`mcp-lock.json` SHA-256 Rug-Pull Guard:** Pin MCP server configs and tool schemas offline and catch hidden prompt-injection or schema drift.
- **Native Getting Started Walkthrough & 5-Second Self-Test:** Built-in VS Code walkthrough (`tokenguard.gettingStarted`), `TokenGuard: Run 5-Second Local Firewall Self-Test`, and `TokenGuard: Copy Zero-Proxy PreToolUse Hook Setup`.
- **100% Local Loopback Proxy (`127.0.0.1:4199`) & Cost/Cache Meter:** Optional local proxy with deterministic secret redaction/blocking and multi-provider spend and cache-hit metering.
- **Offline Ed25519 Licensing (`HA1.*`) & `HA-EVIDENCE-v1` Receipts:** Verifies paid keys completely offline with zero network egress and emits tamper-evident, privacy-firewalled compliance receipts.

## Repository Layout

```text
tokenguard-ide/
├── extension/
│   ├── package.json                  # Dual VS Code / Open VSX manifest (v1.2.0)
│   ├── README.md                     # Bundled VSIX README
│   ├── CHANGELOG.md
│   ├── bin/
│   │   └── tokenguard-hook.mjs       # Offline PreToolUse, mcp-lock, & HA1 license CLI
│   ├── src/
│   │   ├── pretooluse.mjs            # <25ms Secret, Rulefile & Copyleft pre-install gate
│   │   ├── mcpLock.mjs               # HA-MCP-LOCK-v1 SHA-256 rug-pull integrity guard
│   │   ├── offlineLicense.mjs        # Offline Ed25519 HA1.* license verifier
│   │   ├── secretFirewall.mjs        # Regex + Shannon entropy secret & PII redactor
│   │   ├── costTracker.mjs           # Multi-provider pricing & prompt-cache hit meter
│   │   ├── localProxy.mjs            # 127.0.0.1 loopback proxy (redact/block + JSONL)
│   │   ├── instructionAudit.mjs      # AI instruction bloat & ICM architecture advisor
│   │   ├── provenance.mjs            # Git AI-* commit trailers & SOC 2 CSV/JSON exports
│   │   ├── licenseClient.mjs         # Offline-first license & optional rollup client
│   │   ├── extension.mjs             # VS Code / Open VSX host adapter & Walkthrough
│   │   └── vendor/                   # Self-contained vendored zero-egress Ed25519/evidence modules
│   └── test/                         # Zero-dependency Node 22 test suite
├── worker/                           # Optional self-hosted Cloudflare Worker rollup backend
├── marketplace/LISTING.md
└── .github/workflows/publish-vsix.yml
```

## Quick Verification (Node 22+, Zero External Dependencies)

```bash
node --test extension/test/*.test.mjs worker/test/*.test.mjs
```

## Release Publishing (VS Code Marketplace + Open VSX)

Tagging and pushing a release (`git tag v1.2.0 && git push origin v1.2.0`) runs `.github/workflows/publish-vsix.yml`, which executes the full Node 22 test suite, packages a single self-contained `tokenguard-ide.vsix`, publishes it to both **VS Code Marketplace** and **Open VSX Registry**, and attaches the `.vsix` to the GitHub Release.
