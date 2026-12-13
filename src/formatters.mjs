/**
 * Webin MCP Guard — Output Formatters (Terminal ANSI, JSON, SARIF 2.1.0, Markdown PR Comment)
 * Zero external dependencies · Pure Node 20+ ESM.
 */

import * as crypto from 'node:crypto';
import { LINKS, PUBLISHER, RULES, TOOL_NAME, TOOL_VERSION } from './scanner.mjs';
import { formatUsd } from './token_estimator.mjs';

export const PR_COMMENT_MARKER = '<!-- webin-mcp-guard-report -->';

function escapeMarkdownCell(text) {
  return String(text || '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function severityToSarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function severityBadgeMarkdown(severity) {
  switch (severity) {
    case 'critical':
      return '🔴 **CRITICAL**';
    case 'high':
      return '🟠 **HIGH**';
    case 'medium':
      return '🟡 **MEDIUM**';
    default:
      return '🔵 **LOW**';
  }
}

function gradeBadgeMarkdown(grade, score) {
  if (grade === 'A') return `🟢 **Grade A (${score}/100)**`;
  if (grade === 'B') return `🔵 **Grade B (${score}/100)**`;
  if (grade === 'C') return `🟡 **Grade C (${score}/100)**`;
  if (grade === 'D') return `🟠 **Grade D (${score}/100)**`;
  return `🔴 **Grade F (${score}/100)**`;
}

function fingerprintFinding(finding) {
  const payload = `${finding.ruleId}|${finding.relFile}|${finding.server || ''}|${finding.location || ''}|${finding.line}`;
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 32);
}

/**
 * Clean machine-readable JSON audit report.
 */
export function formatJsonReport(report) {
  return JSON.stringify(
    {
      schemaVersion: '1.0.0',
      tool: report.tool,
      scannedAt: report.scannedAt,
      durationMs: report.durationMs,
      score: report.summary.score,
      grade: report.summary.grade,
      summary: report.summary,
      fixes: report.fixes,
      files: report.files,
      findings: report.findings.map((f) => ({
        ruleId: f.ruleId,
        code: f.code,
        severity: f.severity,
        file: f.relFile,
        server: f.server,
        location: f.location,
        line: f.line,
        column: f.column,
        message: f.message,
        remediation: f.remediation,
        fixable: f.fixable,
        suggestedEnvVar: f.suggestedEnvVar,
      })),
      estimatedTokenTax: {
        totalTokensPerTurn: report.summary.estimatedTokens,
        monthlyEstSonnetUsd: report.summary.monthlyEstSonnetUsd,
        models: report.costEstimates,
      },
      links: LINKS,
    },
    null,
    2
  );
}

/**
 * Builds a strict SARIF 2.1.0 object compatible with GitHub Security / Code Scanning.
 */
export function buildSarifReport(report) {
  const ruleEntries = Object.values(RULES);
  const ruleIndexMap = new Map(ruleEntries.map((r, idx) => [r.id, idx]));

  const sarifRules = ruleEntries.map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: {
      text: rule.shortDescription,
    },
    fullDescription: {
      text: rule.fullDescription,
    },
    helpUri: LINKS.portal,
    help: {
      text: `${rule.fullDescription}\n\nDocs: ${LINKS.portal}`,
      markdown: `${rule.fullDescription}\n\n[Webin MCP Guard Documentation](${LINKS.portal})`,
    },
    defaultConfiguration: {
      level: severityToSarifLevel(rule.defaultSeverity),
    },
    properties: {
      tags: rule.tags,
      precision: 'high',
      'security-severity': rule.securitySeverity,
      code: rule.code,
    },
  }));

  const sarifResults = report.findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
    level: severityToSarifLevel(f.severity),
    message: {
      text: `${f.message} Remediation: ${f.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.relFile,
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
            endLine: Math.max(Math.max(1, f.line), f.endLine || f.line),
            endColumn: Math.max(Math.max(1, f.column) + 1, f.endColumn || f.column + 1),
          },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: fingerprintFinding(f),
    },
    properties: {
      severity: f.severity,
      code: f.code,
      server: f.server,
      location: f.location,
      remediation: f.remediation,
    },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            fullName: `${TOOL_NAME} CLI (${PUBLISHER})`,
            version: TOOL_VERSION,
            semanticVersion: TOOL_VERSION,
            organization: PUBLISHER,
            informationUri: LINKS.portal,
            rules: sarifRules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.scannedAt,
          },
        ],
        results: sarifResults,
      },
    ],
  };
}

export function formatSarifReport(report) {
  return JSON.stringify(buildSarifReport(report), null, 2);
}

/**
 * Crisp Markdown PR comment report with severity badges, remediation snippets, FinOps breakdown,
 * and subtle PLG footer links.
 */
export function formatMarkdownReport(report) {
  const { summary, findings, files, costEstimates, fixes } = report;
  const sonnetCost = costEstimates[0];
  const lines = [
    PR_COMMENT_MARKER,
    `## 🛡️ Webin MCP Guard — Security & Token Audit`,
    '',
    `| Security Score | Configs Scanned | Active Servers | Findings | Est. Context Tax |`,
    `| :--- | :---: | :---: | :---: | :--- |`,
    `| ${gradeBadgeMarkdown(summary.grade, summary.score)} | **${summary.filesScanned}** | **${summary.activeServers}**${summary.disabledServers > 0 ? ` (${summary.disabledServers} disabled)` : ''} | 🔴 ${summary.counts.critical} · 🟠 ${summary.counts.high} · 🟡 ${summary.counts.medium} · 🔵 ${summary.counts.low} | **${summary.estimatedTokens.toLocaleString()} tok/turn** (~${formatUsd(sonnetCost?.monthlyTeamCostUsd ?? 0)}/mo) |`,
    '',
  ];

  if (fixes?.fixesApplied?.length > 0) {
    lines.push(
      `> ✨ **Auto-Fix Applied**: Rewrote **${fixes.fixesApplied.length}** hardcoded secret(s) to \`\${ENV_VAR}\` references` +
        (fixes.addedEnvExampleKeys.length > 0
          ? ` and added **${fixes.addedEnvExampleKeys.length}** placeholder key(s) to \`${fixes.envExamplePath}\`.`
          : '.'),
      ''
    );
  }

  if (summary.filesScanned === 0) {
    lines.push(
      'ℹ️ No MCP configuration files (`mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.mcp.json`, `claude_desktop_config.json`) were found in this repository.',
      ''
    );
  } else if (findings.length === 0) {
    lines.push(
      `✅ **All ${summary.filesScanned} MCP configuration file(s) passed with Grade A (100/100)!** No hardcoded secrets, command injection vectors, insecure endpoints, or context-window bloat detected.`,
      ''
    );
  } else {
    lines.push('### Findings & Remediations', '');
    lines.push('| Severity | Rule | Location | Issue & Remediation |');
    lines.push('| :--- | :--- | :--- | :--- |');

    for (const f of findings) {
      const loc = `\`${escapeMarkdownCell(f.relFile)}:${f.line}\`${f.server ? `<br><sub>server: \`${escapeMarkdownCell(f.server)}\`</sub>` : ''}`;
      const detail = `${escapeMarkdownCell(f.message)}<br>**Fix:** ${escapeMarkdownCell(f.remediation)}`;
      lines.push(
        `| ${severityBadgeMarkdown(f.severity)} | \`${f.ruleId}\` | ${loc} | ${detail} |`
      );
    }
    lines.push('');

    const fixableCount = findings.filter((f) => f.fixable).length;
    if (fixableCount > 0) {
      lines.push(
        '```bash',
        '# Safely replace hardcoded secrets with ${ENV_VAR} and generate .env.example',
        'npx webin-mcp-guard --fix',
        '```',
        ''
      );
    }
  }

  if (summary.estimatedTokens > 0) {
    lines.push(
      '<details>',
      `<summary>💰 <strong>FinOps Context-Window Cost Projection</strong> (${summary.estimatedTokens.toLocaleString()} est. tokens/turn · 60 turns/day · 22 workdays/mo)</summary>`,
      '',
      '| Model | Provider | Cost / 1K Turns | Cached / 1K Turns | Est. Monthly / Dev | Context % |',
      '| :--- | :--- | ---: | ---: | ---: | ---: |'
    );
    for (const c of costEstimates) {
      lines.push(
        `| ${c.label} | ${c.provider} | ${formatUsd(c.costPer1kTurnsUsd)} | ${formatUsd(c.cachedCostPer1kTurnsUsd)} | **${formatUsd(c.monthlyTeamCostUsd)}** | ${c.contextPercent}% |`
      );
    }

    if (files.some((f) => f.servers.length > 0)) {
      lines.push('', '**Per-Server Breakdown:**', '');
      for (const file of files) {
        for (const s of file.servers) {
          const status = s.disabled ? 'disabled · 0 tok' : `~${s.estimatedTokens.toLocaleString()} tok · ${s.profile}`;
          lines.push(`- \`${file.file}\` → **${s.name}** (\`${s.transport}\`) — ${status}`);
        }
      }
    }
    lines.push('', '</details>', '');
  }

  lines.push(
    '---',
    `<sub>Audited by **[Webin MCP Guard](${LINKS.portal})** (${PUBLISHER}) · [Free VS Code / Cursor Extension](${LINKS.vscodeMarketplace}) · [Pro Team License ($29 one-time)](${LINKS.polarPro}) · [Live x402 Package CVE Check](${LINKS.x402PackageRisk})</sub>`
  );

  return lines.join('\n');
}

/**
 * Developer-friendly ANSI terminal output (respects NO_COLOR / non-TTY).
 */
export function formatTerminalReport(report, options = {}) {
  const useColor = options.useColor ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
  const c = useColor
    ? {
        reset: '\x1b[0m',
        bold: '\x1b[1m',
        dim: '\x1b[2m',
        red: '\x1b[31m',
        green: '\x1b[32m',
        yellow: '\x1b[33m',
        blue: '\x1b[34m',
        cyan: '\x1b[36m',
        magenta: '\x1b[35m',
        bgRed: '\x1b[41m\x1b[37m',
        bgYellow: '\x1b[43m\x1b[30m',
        bgBlue: '\x1b[44m\x1b[37m',
      }
    : {
        reset: '',
        bold: '',
        dim: '',
        red: '',
        green: '',
        yellow: '',
        blue: '',
        cyan: '',
        magenta: '',
        bgRed: '',
        bgYellow: '',
        bgBlue: '',
      };

  const { summary, findings, costEstimates, fixes } = report;
  const gradeColor =
    summary.grade === 'A'
      ? c.green
      : summary.grade === 'B'
        ? c.cyan
        : summary.grade === 'C'
          ? c.yellow
          : c.red;

  const sonnet = costEstimates[0];
  const gpt5 = costEstimates.find((m) => m.modelId === 'gpt-5');

  const lines = [
    '',
    `${c.bold}${c.cyan}Webin MCP Guard v${TOOL_VERSION}${c.reset} ${c.dim}— MCP Config Security & Token FinOps Audit${c.reset}`,
    `${c.dim}${'─'.repeat(72)}${c.reset}`,
    `  Security Score : ${c.bold}${gradeColor}${summary.score}/100 (Grade ${summary.grade})${c.reset}`,
    `  Configs Scanned: ${c.bold}${summary.filesScanned}${c.reset} file(s) · ${c.bold}${summary.activeServers}${c.reset} active server(s)${summary.disabledServers > 0 ? ` (${summary.disabledServers} disabled)` : ''}`,
    `  Findings       : ${c.red}${summary.counts.critical} critical${c.reset} · ${c.yellow}${summary.counts.high} high${c.reset} · ${c.magenta}${summary.counts.medium} medium${c.reset} · ${c.blue}${summary.counts.low} low${c.reset}`,
    `  Token Tax      : ${c.bold}~${summary.estimatedTokens.toLocaleString()} tokens/turn${c.reset} ${c.dim}(Sonnet 4.5: ~${formatUsd(sonnet?.monthlyTeamCostUsd ?? 0)}/mo · GPT-5: ~${formatUsd(gpt5?.monthlyTeamCostUsd ?? 0)}/mo)${c.reset}`,
    `  Scan Time      : ${c.dim}${report.durationMs}ms${c.reset}`,
    '',
  ];

  if (fixes?.fixesApplied?.length > 0) {
    lines.push(
      `${c.green}${c.bold}  ✓ Auto-Fix Applied:${c.reset} Rewrote ${fixes.fixesApplied.length} hardcoded secret(s) to \${ENV_VAR}` +
        (fixes.addedEnvExampleKeys.length > 0
          ? ` and updated ${fixes.envExamplePath} (+${fixes.addedEnvExampleKeys.length} key(s)).`
          : '.'),
      ''
    );
  }

  if (summary.filesScanned === 0) {
    lines.push(`  ${c.dim}No MCP config files found under ${report.rootDir}.${c.reset}`, '');
  } else if (findings.length === 0) {
    lines.push(`  ${c.green}${c.bold}✓ Clean!${c.reset} All MCP configs passed security & FinOps checks.`, '');
  } else {
    for (const f of findings) {
      const sevLabel =
        f.severity === 'critical'
          ? `${c.bgRed} CRITICAL ${c.reset}`
          : f.severity === 'high'
            ? `${c.red}${c.bold}HIGH${c.reset}`
            : f.severity === 'medium'
              ? `${c.yellow}${c.bold}MEDIUM${c.reset}`
              : `${c.blue}LOW${c.reset}`;

      lines.push(
        `  ${sevLabel} ${c.bold}[${f.ruleId}]${c.reset} ${c.cyan}${f.relFile}:${f.line}${c.reset}`,
        `    ${f.message}`,
        `    ${c.dim}Fix: ${f.remediation}${c.reset}`,
        ''
      );
    }

    const fixableCount = findings.filter((f) => f.fixable).length;
    if (fixableCount > 0) {
      lines.push(
        `  ${c.yellow}${c.bold}Tip:${c.reset} Run ${c.cyan}npx webin-mcp-guard --fix${c.reset} to replace ${fixableCount} secret(s) with \${ENV_VAR} and update .env.example.`,
        ''
      );
    }
  }

  lines.push(
    `${c.dim}${'─'.repeat(72)}${c.reset}`,
    `${c.dim}VS Code / Cursor Extension : ${LINKS.vscodeMarketplace}${c.reset}`,
    `${c.dim}Pro Team License ($29)     : ${LINKS.polarPro}${c.reset}`,
    `${c.dim}Live x402 Package CVE Check: ${LINKS.x402PackageRisk}${c.reset}`,
    ''
  );

  return lines.join('\n');
}
