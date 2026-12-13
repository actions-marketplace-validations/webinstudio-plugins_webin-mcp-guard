---
name: mcp-security-audit
description: Audit mcp.json, .cursor/mcp.json, .vscode/mcp.json, and claude_desktop_config.json for hardcoded API secrets, command-injection flags, unpinned npx/uvx tools, and context-window token bloat using Webin MCP Guard (100% local, zero telemetry).
---

# MCP Security & Token Budget Audit (`webin-mcp-guard`)

Use this skill whenever editing, reviewing, or debugging MCP server configurations (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) or onboarding new MCP servers into a Cursor / VS Code / Claude project.

## Quick Run (Zero Dependencies, 100% Local)

```bash
# 1. Scan repository for leaked secrets, dangerous flags, and context-window token bloat
npx github:webinstudio-plugins/webin-mcp-guard .

# 2. Safely refactor hardcoded secrets to ${ENV_VAR} references and generate .env.example
npx github:webinstudio-plugins/webin-mcp-guard . --fix

# 3. Export GitHub Code Scanning SARIF 2.1.0 report in CI
npx github:webinstudio-plugins/webin-mcp-guard . --sarif mcp-guard.sarif --fail-on high
```

## Rules Enforced (`MCP-SEC-001` – `MCP-CFG-010`)
- **Secrets (`MCP-SEC-001`):** Detects 12+ credential formats (`sk-`, `sk-ant-`, `ghp_`, `github_pat_`, `AKIA`, `sk_live_`, `xoxb-`, `AIza`, Bearer tokens, DB URIs) and redacts raw values in all output formats.
- **Dangerous Execution (`MCP-SEC-002` / `003`):** Flags `--dangerously-skip-permissions`, `autoApprove: ["*"]`, `curl | sh`, `eval`, and wildcard filesystem roots (`/`, `~`, `C:\`).
- **Supply Chain & Transport (`MCP-SEC-004` / `005`):** Flags unpinned `npx -y` / `uvx` invocations and non-localhost unencrypted `http://` MCP endpoints.
- **FinOps Token Bloat (`MCP-CFG-009` / `010`):** Estimates per-server tool schema token overhead across GPT-5, Claude Sonnet/Opus 4.5, and Gemini 2.5 Pro/Flash.

## Companion IDE Extension
Install the companion real-time editor extension in Cursor or VS Code:
- VS Code / Cursor Marketplace: https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-mcp-guard
- GitHub Repository & Reusable GitHub Action (`uses: webinstudio-plugins/webin-mcp-guard@v1`): https://github.com/webinstudio-plugins/webin-mcp-guard
