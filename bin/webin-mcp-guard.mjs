#!/usr/bin/env node
/**
 * Webin MCP Guard CLI — Zero-Dependency MCP Config Security & FinOps Auditor
 * Usage: npx webin-mcp-guard [path] [--fix] [--json] [--markdown] [--sarif <file>] [--fail-on <critical|high|medium|low|none>]
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  formatTerminalReport,
} from '../src/formatters.mjs';
import {
  LINKS,
  SEVERITY_RANK,
  TOOL_NAME,
  TOOL_VERSION,
  scanRepository,
  shouldFailOn,
} from '../src/scanner.mjs';

function printHelp() {
  const help = `
${TOOL_NAME} v${TOOL_VERSION} — MCP Config Security & Token FinOps CLI (Webin Studio)

Usage:
  npx webin-mcp-guard [path] [options]

Options:
  --fix                         Rewrite hardcoded secrets to \${ENV_VAR} in place & update .env.example
  --json                        Emit machine-readable JSON audit report to stdout
  --markdown, --md              Emit GitHub PR comment Markdown report to stdout
  --sarif <file>                Write SARIF 2.1.0 report for GitHub Security / Code Scanning
  --fail-on <level>             Exit with code 1 on findings >= level (critical|high|medium|low|none)
  --token-threshold <number>    Estimated per-turn token threshold for bloat alert (default: 15000)
  --max-servers <number>        Active MCP server count threshold for bloat alert (default: 4)
  --no-color                    Disable ANSI terminal colors
  -v, --version                 Show CLI version
  -h, --help                    Show this help message

Examples:
  npx webin-mcp-guard .
  npx webin-mcp-guard . --fix
  npx webin-mcp-guard . --fail-on high --sarif mcp-guard.sarif
  npx webin-mcp-guard . --markdown > pr-comment.md
  npx webin-mcp-guard .vscode/mcp.json --json

Links:
  VS Code / Cursor Extension : ${LINKS.vscodeMarketplace}
  Pro Team License ($29)     : ${LINKS.polarPro}
  Live x402 Package CVE Check: ${LINKS.x402PackageRisk}
`.trimStart();
  process.stdout.write(help);
}

function parseArgs(argv) {
  const opts = {
    targetPath: '.',
    fix: false,
    json: false,
    markdown: false,
    sarifPath: null,
    failOn: 'none',
    tokenThreshold: 15_000,
    maxServers: 4,
    noColor: false,
    help: false,
    version: false,
  };

  let positionalSet = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];

    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      continue;
    }
    if (arg === '-v' || arg === '--version') {
      opts.version = true;
      continue;
    }
    if (arg === '--fix') {
      opts.fix = true;
      continue;
    }
    if (arg === '--json') {
      opts.json = true;
      continue;
    }
    if (arg === '--markdown' || arg === '--md') {
      opts.markdown = true;
      continue;
    }
    if (arg === '--no-color') {
      opts.noColor = true;
      continue;
    }

    if (arg === '--sarif') {
      const next = argv[++i];
      if (!next || next.startsWith('-')) {
        throw new Error('Missing file path for --sarif <path>.');
      }
      opts.sarifPath = next;
      continue;
    }
    if (arg.startsWith('--sarif=')) {
      const val = arg.slice('--sarif='.length).trim();
      if (!val) throw new Error('Missing file path for --sarif=<path>.');
      opts.sarifPath = val;
      continue;
    }

    if (arg === '--fail-on') {
      const next = argv[++i];
      if (!next) throw new Error('Missing severity level for --fail-on <critical|high|medium|low|none>.');
      opts.failOn = next.toLowerCase();
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length).trim().toLowerCase();
      continue;
    }

    if (arg === '--token-threshold') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 100) {
        throw new Error('Invalid value for --token-threshold (expected integer >= 100).');
      }
      opts.tokenThreshold = Math.round(next);
      continue;
    }
    if (arg.startsWith('--token-threshold=')) {
      const next = Number(arg.slice('--token-threshold='.length));
      if (!Number.isFinite(next) || next < 100) {
        throw new Error('Invalid value for --token-threshold (expected integer >= 100).');
      }
      opts.tokenThreshold = Math.round(next);
      continue;
    }

    if (arg === '--max-servers') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 1) {
        throw new Error('Invalid value for --max-servers (expected integer >= 1).');
      }
      opts.maxServers = Math.round(next);
      continue;
    }
    if (arg.startsWith('--max-servers=')) {
      const next = Number(arg.slice('--max-servers='.length));
      if (!Number.isFinite(next) || next < 1) {
        throw new Error('Invalid value for --max-servers (expected integer >= 1).');
      }
      opts.maxServers = Math.round(next);
      continue;
    }

    if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}. Run with --help for usage.`);
    }

    if (!positionalSet) {
      opts.targetPath = arg;
      positionalSet = true;
    } else {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
  }

  if (!(opts.failOn in SEVERITY_RANK)) {
    throw new Error(
      `Invalid --fail-on severity "${opts.failOn}". Expected one of: critical, high, medium, low, none.`
    );
  }

  if (opts.json && opts.markdown) {
    throw new Error('Cannot combine --json and --markdown simultaneously. Choose one stdout format.');
  }

  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exit(0);
  }

  let report;
  try {
    report = scanRepository(opts.targetPath, {
      fix: opts.fix,
      tokenThreshold: opts.tokenThreshold,
      maxServers: opts.maxServers,
    });
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }

  if (opts.sarifPath) {
    const absSarif = path.resolve(opts.sarifPath);
    fs.mkdirSync(path.dirname(absSarif), { recursive: true });
    fs.writeFileSync(absSarif, formatSarifReport(report) + '\n', 'utf8');
  }

  if (opts.json) {
    process.stdout.write(formatJsonReport(report) + '\n');
  } else if (opts.markdown) {
    process.stdout.write(formatMarkdownReport(report) + '\n');
  } else {
    const terminalText = formatTerminalReport(report, {
      useColor: !opts.noColor && Boolean(process.stdout.isTTY) && !process.env.NO_COLOR,
    });
    process.stdout.write(terminalText);
    if (opts.sarifPath) {
      process.stdout.write(`  SARIF 2.1.0 report written to: ${opts.sarifPath}\n\n`);
    }
  }

  if (shouldFailOn(report.findings, opts.failOn)) {
    process.exit(1);
  }
}

main();
