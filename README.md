# 🛡️ Webin MCP Guard — CLI & GitHub Action

> **Try Instantly in Browser (0 bytes uploaded):** [Free 100% Browser-Local AI Config Security & Token Scanner](https://webinstudio-plugins.github.io/webin-studio-products/scanner.html)  
> **Save 44% (Best Value):** [Complete 3-in-1 AI Security Suite Lifetime Bundle ($49 once — unlocks MCP Guard + AgentRules Guard + AI Ignore Guard)](https://buy.polar.sh/polar_cl_wFPg8AlTCi75rNNyMqmluSwyBOwpLeiTmMN6o0oCPlp)

**Zero-dependency security scanner, secret redactor, SARIF 2.1.0 exporter & LLM token-bloat FinOps auditor for Model Context Protocol (MCP) configs.**

[![VS Code Marketplace](https://img.shields.io/badge/VS%20Code%20%2F%20Cursor-Webin%20MCP%20Guard-007ACC?logo=visualstudiocode&logoColor=white)](https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-mcp-guard)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-Zero%20Deps%20Node%2020-2088FF?logo=githubactions&logoColor=white)](#5-line-github-action-ci-gate--pr-comments)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Lifetime Pro](https://img.shields.io/badge/Pro%20Team%20License-%2429%20one--time-8B5CF6)](https://buy.polar.sh/polar_cl_F4OL9JsOeBCUx5C12rX39E6rtABakB5QuoEPn0oB9b0)

One leaked `sk-...` or `ghp_...` key in `.cursor/mcp.json`, one unpinned `npx -y` supply-chain command, or 6 bloated MCP servers injecting **18,000+ tool-schema tokens on every LLM turn** can expose credentials and burn `$40–$300/mo` per developer.

**Webin MCP Guard** scans every MCP config across your repo in **<150ms** with **zero runtime dependencies** (pure Node 20+ ESM) — locally via `npx`, automatically on PRs via GitHub Actions, and live inside VS Code & Cursor.

---

## ⚡ 1-Line Quickstart (`npx`)

```bash
npx webin-mcp-guard .
```

Auto-fix hardcoded secrets to `${ENV_VAR}` and safely generate `.env.example` (never prints or writes real secrets):

```bash
npx webin-mcp-guard . --fix
```

Gate CI/CD pipelines & export **SARIF 2.1.0** for GitHub Security / Code Scanning:

```bash
npx webin-mcp-guard . --fail-on high --sarif mcp-guard.sarif
```

---

## 🤖 5-Line GitHub Action (CI Gate + PR Comments + SARIF)

Drop this into `.github/workflows/mcp-guard.yml` (see full template in [`examples/mcp-guard-workflow.yml`](./examples/mcp-guard-workflow.yml)):

```yaml
- uses: webinstudio-plugins/webin-mcp-guard@v1
  with:
    path: '.'
    fail-on: 'high'
    sarif-file: 'mcp-guard.sarif'
    comment-pr: 'true'
```

### Action Inputs & Outputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Directory or single MCP config file path to scan |
| `fail-on` | `high` | Fail check on findings ≥ severity (`critical`, `high`, `medium`, `low`, `none`) |
| `sarif-file` | `mcp-guard.sarif` | Output path for GitHub Code Scanning SARIF 2.1.0 alerts |
| `comment-pr` | `true` | Post/update a formatted Markdown audit table on pull requests |

**Outputs:** `score` (`0–100`), `grade` (`A–F`), `findings-count`, `critical-count`, `estimated-tokens`.

---

## 🖥️ Example Terminal Output

```text
Webin MCP Guard v1.1.0 — MCP Config Security & Token FinOps Audit
────────────────────────────────────────────────────────────────────────
  Security Score : 18/100 (Grade F)
  Configs Scanned: 2 file(s) · 5 active server(s) (1 disabled)
  Findings       : 3 critical · 2 high · 3 medium · 0 low
  Token Tax      : ~16,420 tokens/turn (Sonnet 4.5: ~$65.02/mo · GPT-5: ~$27.09/mo)
  Scan Time      : 14ms

   CRITICAL  [MCP-SEC-001] .cursor/mcp.json:6
    Hardcoded OpenAI API Key detected in "openai.env.OPENAI_API_KEY" (value redacted).
    Fix: Replace with "${OPENAI_API_KEY}" and set OPENAI_API_KEY in your local .env file (or run `npx webin-mcp-guard --fix`).

   CRITICAL  [MCP-SEC-003] .cursor/mcp.json:14
    Dangerous flag "--dangerously-skip-permissions" enabled on MCP server "shell-runner".
    Fix: Remove "--dangerously-skip-permissions" from "shell-runner" to preserve sandbox and user-approval guardrails.

  HIGH [MCP-SEC-005] .vscode/mcp.json:9
    Root filesystem mount ("/") exposed to MCP server "filesystem".
    Fix: Scope filesystem access strictly to the project workspace directory (e.g. "./src" or "${workspaceFolder}").

  MEDIUM [MCP-FIN-009] .cursor/mcp.json:1
    Context-window token bloat in .cursor/mcp.json: 5 active MCP servers (recommended max: 4) and ~16,420 estimated schema tokens/turn (~$65.02/mo per dev on Claude Sonnet 4.5).
    Fix: Set "disabled": true on rarely used servers or scope tools via "allowedTools" to cut per-turn LLM context tax.

  Tip: Run npx webin-mcp-guard --fix to replace 2 secret(s) with ${ENV_VAR} and update .env.example.
```

---

## 🔍 What Webin MCP Guard Detects (10 High-Signal Rules)

Auto-discovers `mcp.json`, `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.windsurf/mcp.json`, `.copilot/mcp-config.json`, `claude_desktop_config.json`, and `**/mcp.json` (ignoring `node_modules` and `.git`).

| Rule ID | Severity | Check |
| :--- | :---: | :--- |
| `MCP-SEC-001` | 🔴 Critical | Hardcoded API keys & tokens (OpenAI `sk-`, Anthropic `sk-ant-`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Stripe `sk_live_`, Slack `xoxb-`, Google `AIza`, Cloudflare, Bearer, Private Keys, DB passwords) — **100% redacted in all outputs** |
| `MCP-SEC-002` | 🟠 High | High-entropy & sensitive credential strings hardcoded in `env` or `headers` |
| `MCP-SEC-003` | 🔴 Critical | Dangerous permission-bypass flags (`--dangerously-skip-permissions`, `--no-sandbox`, `--allow-all`, `autoApprove: ["*"]`) |
| `MCP-SEC-004` | 🔴 Critical | Command injection vectors (`curl \| sh`, `wget \| bash`, `eval`, shell interpreter metacharacters) |
| `MCP-SEC-005` | 🟠 High | Wildcard & overly broad filesystem mounts (`/`, `~`, `C:\`, `*`, `~/.ssh`, `~/.aws`, `/etc`) |
| `MCP-SEC-006` | 🟠 High | Unencrypted `http://` or `ws://` remote MCP server endpoints (non-localhost) |
| `MCP-SEC-007` | 🟡 Medium | Unpinned `npx -y`, `uvx`, `bunx`, `pnpx` package execution (supply-chain risk) |
| `MCP-GOV-008` | 🟡 Medium | Missing `disabled` / `allowedTools` / `--read-only` governance on high-privilege DB, shell & infra servers |
| `MCP-FIN-009` | 🟡 Medium | Context-window token bloat (>4 active servers or >15,000 estimated schema tokens/turn) + 6-model LLM FinOps cost matrix |
| `MCP-CFG-010` | 🟠 High | Invalid JSON syntax, broken MCP schema/transports, missing commands/URLs & cross-file config drift |

---

## 🛠️ CLI Options

```text
npx webin-mcp-guard [path] [options]

  --fix                       Rewrite hardcoded secrets to ${ENV_VAR} in place & update .env.example
  --json                      Emit machine-readable JSON audit report (score, grade, findings, token tax)
  --markdown, --md            Emit formatted Markdown PR comment table with remediation snippets
  --sarif <path>              Emit SARIF 2.1.0 report for GitHub Security / Code Scanning
  --fail-on <level>           Exit code 1 on findings >= critical | high | medium | low | none
  --token-threshold <number>  Custom per-turn token bloat threshold (default: 15000)
  --max-servers <number>      Custom max active servers threshold (default: 4)
  --no-color                  Disable ANSI terminal colors
  -v, --version               Print CLI version
  -h, --help                  Print help
```

---

## 🚀 Upgrade Your Full MCP Security Stack (Webin Studio)

| Tool | Best For | Link |
| :--- | :--- | :--- |
| **CLI & GitHub Action** (this repo) | Pre-commit, CI/CD PR gates, SARIF Code Scanning, `--fix` secret redaction | `npx webin-mcp-guard .` (MIT, Free) |
| **VS Code & Cursor Extension** | Real-time inline diagnostics, 1-click `${env:VAR}` Quick Fixes & live Status Bar monthly cost ticker | [Install Free on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-mcp-guard) |
| **Webin MCP Guard Pro Team License** | Full 6-Model FinOps Matrix (Claude Sonnet/Opus 4.5, GPT-5, Gemini 2.5), deep binary path audit & exportable team reports | [**Buy Lifetime Pro — $29 one-time (Polar.sh)**](https://buy.polar.sh/polar_cl_F4OL9JsOeBCUx5C12rX39E6rtABakB5QuoEPn0oB9b0) |
| **Live x402 Package CVE Check** | Real-time npm/PyPI MCP server package supply-chain & CVE risk briefs | [Inspect Package Risk API](https://webinstudio-x402-mcp-gateway.thenthenthen.workers.dev/v1/preview/package-risk-brief) |

---

## 🔒 Privacy & Zero Telemetry

Webin MCP Guard runs **100% locally** with **zero runtime dependencies** and **zero telemetry**. Your config files, `.env` files, and secrets never leave your machine or CI runner, and raw secret values are never printed to stdout, JSON, SARIF, Markdown, or `.env.example`.

Built with ❤️ by **[Webin Studio](https://webinstudio-plugins.github.io/webin-studio-products/#mcp-guard)** · `support@webinstudio.co.kr`
