# TokenGuard IDE (`T3-11`)

Multi-IDE **AI Token Budget**, **Local Prompt-Secret & PII Firewall**, and **SOC 2 / ISO 42001 AI-Commit Provenance** extension (dual-publishable to **VS Code Marketplace** + **Open VSX** for VS Code, Cursor, Windsurf, VSCodium, and Antigravity) paired with a **Cloudflare Worker Team License & Audit Rollup Backend**.

## Architecture

```
tokenguard-ide/
├── extension/
│   ├── package.json                # Dual VS Code / Open VSX extension manifest
│   ├── README.md                   # Bundled VSIX README
│   ├── .vscodeignore
│   ├── src/
│   │   ├── secretFirewall.mjs      # Local regex + Shannon entropy secret/PII redactor
│   │   ├── costTracker.mjs         # Late-2026 multi-provider pricing & cache-hit engine
│   │   ├── localProxy.mjs          # 127.0.0.1 loopback proxy (redact/block + JSONL telemetry)
│   │   ├── provenance.mjs          # Git AI-* commit trailers + SOC 2 / ISO 42001 CSV/JSON export
│   │   ├── licenseClient.mjs       # Offline/online license key parser & Worker client
│   │   └── extension.mjs           # VS Code / Open VSX host adapter (status bar, diagnostics, commands)
│   └── test/
│       ├── secretFirewall.test.mjs
│       ├── costTracker.test.mjs
│       ├── localProxy.test.mjs
│       ├── provenance.test.mjs
│       └── extension.test.mjs
├── worker/
│   ├── wrangler.toml               # Cloudflare Worker & KV configuration
│   ├── package.json
│   ├── src/
│   │   ├── index.mjs               # Worker routes: /health, /webhooks/stripe, /v1/license/verify, /v1/audit/rollup
│   │   ├── crypto.mjs              # Web Crypto HMAC-SHA256 Stripe signature & license signing/verifying
│   │   ├── privacyGuard.mjs        # Strict 422 zero-code/zero-secret rollup validator
│   │   └── nodeServer.mjs          # Local Node 22 HTTP runner for dev & automated tests
│   └── test/
│       └── worker.test.mjs
├── marketplace/
│   └── LISTING.md                  # SEO store listing copy, pricing table & privacy guarantee
└── .github/workflows/
    └── publish-vsix.yml            # CI: test -> single VSIX -> VS Code Marketplace + Open VSX
```

## Quick Verification (Node 22, Zero External Dependencies)

```bash
node --test extension/test/*.test.mjs worker/test/*.test.mjs
```

Run the Worker locally on Node 22:

```bash
PORT=8787 node worker/src/nodeServer.mjs
```

---

## Dual-Marketplace Publisher Launch Steps

### 1. Visual Studio Code Marketplace (VS Code)
1. Create a publisher (e.g., `tokenguard`) at https://marketplace.visualstudio.com/manage.
2. In Azure DevOps (**User Settings → Personal Access Tokens**), create a PAT with **Organization: All accessible organizations** and scope **Marketplace → Manage**.
3. Save the token in your GitHub repository Secrets as `VSCE_PAT`.

### 2. Open VSX Registry (Cursor, Windsurf, VSCodium, Antigravity)
1. Sign in with GitHub at https://open-vsx.org and accept the Eclipse Publisher Agreement.
2. Create an Access Token under **Settings → Access Tokens**.
3. Claim the matching namespace (`tokenguard`) once:
   ```bash
   npx ovsx create-namespace tokenguard -p "$OVSX_PAT"
   ```
4. Save the token in your GitHub repository Secrets as `OVSX_PAT`.

### 3. Publish Identical `.vsix` to Both Marketplaces
Tag and push a release (`git tag v1.0.0 && git push origin v1.0.0`), or trigger `.github/workflows/publish-vsix.yml` manually. CI runs the full test suite, builds a single `tokenguard-ide.vsix`, and publishes it to both VS Code Marketplace and Open VSX.

---

## Cloudflare Worker & Stripe Launch Steps

### 1. Provision Cloudflare KV & Secrets
```bash
cd worker
npx wrangler kv namespace create LICENSES_KV
npx wrangler kv namespace create AUDIT_KV
```
Copy both returned namespace IDs into `worker/wrangler.toml`, then set production secrets:
```bash
npx wrangler secret put STRIPE_WEBHOOK_SECRET
npx wrangler secret put LICENSE_SIGNING_SECRET
npx wrangler deploy
```

### 2. Configure Stripe Products & Webhook
1. Create two recurring monthly Stripe Prices in Stripe Dashboard:
   - **TokenGuard Team**: \$49/month (up to 10 developers) — set `metadata.tier = "team"` and put the price ID in `STRIPE_PRICE_TEAM`.
   - **TokenGuard Org**: \$149/month (up to 40 developers) — set `metadata.tier = "org"` and put the price ID in `STRIPE_PRICE_ORG`.
2. In **Stripe Dashboard → Developers → Webhooks → Add endpoint**:
   - **Endpoint URL:** `https://<your-worker-domain>/webhooks/stripe`
   - **Events to listen for:**
     - `checkout.session.completed`
     - `invoice.paid`
     - `customer.subscription.deleted`
3. Copy the webhook signing secret (`whsec_...`) and set it via `wrangler secret put STRIPE_WEBHOOK_SECRET`.
4. Point `tokenguard.license.serverUrl` in `extension/package.json` to your deployed Worker custom domain (e.g., `https://api.tokenguard.dev`).
