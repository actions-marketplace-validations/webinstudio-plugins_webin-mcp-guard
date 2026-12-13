# Webin MCP Guard — AI Config Validator, Secret Scanner & Token Cost Estimator

**Stop leaking hardcoded API keys in `mcp.json` and burning `$40–$300/mo` in hidden MCP tool-schema token bloat.**

Every Model Context Protocol (MCP) server you attach to **VS Code, Cursor, Claude Desktop, Windsurf, or GitHub Copilot** injects hundreds or thousands of schema tokens into **every single agent turn** — and one stray hardcoded `sk-...` or `ghp_...` token in `mcp.json` can expose your workspace in seconds.

**Webin MCP Guard** scans your workspace automatically the moment you open it, surfaces instant security + monthly cost metrics right in your Status Bar (`MCP Guard: 2 issues · ~$38/mo`), and includes an automatic **Zero-Card 14-Day Free Pro Trial** on install.

> **[Buy Lifetime Pro ($29 via Polar.sh)](https://buy.polar.sh/polar_cl_F4OL9JsOeBCUx5C12rX39E6rtABakB5QuoEPn0oB9b0)** · **$29 one-time (Lifetime Pro — no subscription)** · [Product Portal & Docs](https://webinstudio-plugins.github.io/webin-studio-products/#mcp-guard)

---

## See It in Action

### 1. Real-Time Diagnostics, Secret Scanner & 1-Click `${env:VAR}` Quick Fixes
Catch hardcoded OpenAI, Anthropic, Gemini, GitHub, Slack, AWS, Stripe, and Bearer credentials, broken script/command paths, missing `.env` references, and invalid JSON-RPC `2.0` schemas before you commit.

![MCP Guard Real-Time Diagnostics & Hardcoded Secret Scanner](https://webinstudio-plugins.github.io/webin-studio-products/assets/vscode_mcp_guard_promo_1_diagnostics.png)

### 2. Multi-Model LLM Token Cost & FinOps Matrix
Click the Status Bar metric (`MCP Guard: 2 issues · ~$38/mo` or `MCP Guard: Clean`) to open the full Token Cost & Security Report across **Claude Sonnet 4.5, Claude Opus 4.5, GPT-5, GPT-4.1, Gemini 2.5 Pro, and Gemini 2.5 Flash**.

![MCP Guard Multi-Model LLM Token Cost & FinOps Matrix](https://webinstudio-plugins.github.io/webin-studio-products/assets/vscode_mcp_guard_promo_2_cost_matrix.png)

---

## Instant "Aha Moment" — Zero Configuration Needed

1. **Install & Open Any Repo**: Automatically detects `.vscode/mcp.json`, `.cursor/mcp.json`, `.windsurf/mcp.json`, `.copilot/mcp-config.json`, `claude_desktop_config.json`, `mcp.json`, OpenAPI 3.x agent specs, and MCP JSON-RPC tool manifests.
2. **Live Status Bar Metric**: Immediately displays real-time risk and monthly FinOps spend (e.g. `MCP Guard: 2 issues · ~$38/mo` or `MCP Guard: Clean`). Click to launch the full interactive report.
3. **1-Click Hardcoded Secret Quick Fix**: Replaces raw secrets inside `env` and `headers` with safe `${env:VAR}` interpolation in a single click.
4. **Zero-Card 14-Day Pro Trial**: All Pro features unlock automatically on first install — no account, no credit card, no friction.

---

## Free vs. 14-Day Free Trial vs. Lifetime Pro (`$29` One-Time)

| Feature | Free (Forever) | 14-Day Free Trial (Zero Card) | Lifetime Pro (`$29` One-Time) |
| :--- | :---: | :---: | :---: |
| Real-time JSON & MCP schema diagnostics | Included | Included | **Included** |
| Hardcoded API secret scanner + 1-Click Quick Fix | Included | Included | **Included** |
| Auto-scan Status Bar metric (`issues · ~$X/mo`) | Included | Included | **Included** |
| Single-model token & monthly cost estimate | Included | Included | **Included** |
| Full **6-Model LLM Cost & FinOps Matrix** (Claude, GPT-5, Gemini) | 1 Model Preview | **Unlocked** | **Unlimited Forever** |
| Deep local binary & script path verification (`node ./missing.js`) | — | **Unlocked** | **Included Forever** |
| Cross-file duplicate server & tool collision audit | — | **Unlocked** | **Included Forever** |
| Exportable **Markdown & JSON FinOps Audit Reports** for PRs | — | **Unlocked** | **Included Forever** |
| Price | `$0` | `$0` for 14 days | **`$29` one-time (no subscription)** |

### Unlock Lifetime Pro — Pay Once, Own Forever

- **[Buy Lifetime Pro ($29 via Polar.sh)](https://buy.polar.sh/polar_cl_F4OL9JsOeBCUx5C12rX39E6rtABakB5QuoEPn0oB9b0)** — **$29 one-time (Lifetime Pro — no subscription)**, instant license key delivery via Polar.sh Merchant of Record (global tax/VAT & invoices handled automatically).
- Activate anytime via Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) → **`MCP Guard: Activate Pro License Key`**.

---

## Key Commands

- `MCP Guard: Open Token Cost & Security Report` — Open the interactive Multi-Model Cost Matrix & Security Diagnostics dashboard.
- `MCP Guard: Audit Workspace Configs` — Run a full workspace scan across all MCP & OpenAPI configs.
- `MCP Guard: Export FinOps Audit Report (Pro)` — Export Markdown (`.md`) or JSON (`.json`) audit reports for team reviews and PRs.
- `MCP Guard: Start 14-Day Free Pro Trial` — Check or start your zero-card 14-day Pro trial.
- `Webin MCP Guard: Upgrade to Lifetime Pro ($29)` — Open the live Polar.sh checkout directly.
- `MCP Guard: Activate Pro License Key` — Activate your Polar.sh license key (`WEBIN_MCP_...`) with 7-day offline grace support.

---

## Privacy & Zero Telemetry

All JSON parsing, schema validation, secret scanning, `.env` key resolution, and token estimation run **100% locally inside your editor**. Your `.env` values, source code, and MCP config contents are **never transmitted anywhere**.

Network requests occur **only** if you explicitly activate or re-validate a Pro license key against `api.polar.sh`.

---

Built by **Webin Studio** · [Product Portal](https://webinstudio-plugins.github.io/webin-studio-products/#mcp-guard) · `support@webinstudio.co.kr`
