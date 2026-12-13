---
name: mcp-config-audit
description: Audit mcp.json and .mcp.json configurations for hardcoded API keys, dangerous shell execution flags, unpinned npx/uvx supply-chain packages, and LLM context token bloat using Webin MCP Guard (100% offline, zero dependencies).
---
# MCP Config Security & Token Cost Audit Skill

Use this skill whenever reviewing, editing, or onboarding `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, or `.cursor/mcp.json`.

## Quick Offline Audit (Zero Network Calls)
1. Run the zero-dependency MIT CLI locally:
   ```bash
   npx github:webinstudio-plugins/webin-mcp-guard .
   ```
2. Auto-refactor hardcoded secrets in `env` blocks into safe `${ENV_VAR}` placeholders:
   ```bash
   npx github:webinstudio-plugins/webin-mcp-guard . --fix
   ```
3. Or test instantly in your browser (100% client-side, zero uploads):
   https://webinstudio-plugins.github.io/webin-studio-products/scanner.html#mcp

## Security Checklist
- Replace all hardcoded API tokens, bearer keys, AWS/Stripe/OpenAI/GitHub secrets with environment variable interpolation (`${env:ENV_VAR}` in Cursor / `${ENV_VAR}` in Claude Code).
- Pin `npx` / `uvx` MCP server versions instead of `@latest`.
- Restrict filesystem mounts and remove unnecessary shell flags.
- Track total estimated MCP schema tokens per turn to avoid silent LLM bill bloat.
