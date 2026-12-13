/**
 * Webin MCP Guard — Zero-Dependency Security & FinOps Scanner Engine
 * Pure Node 20+ ESM · Consistent with Webin MCP Guard VS Code Extension v1.1.0.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  calculateModelCosts,
  estimateJsonTokens,
  estimateServerSchemaTokens,
  estimateTokens,
} from './token_estimator.mjs';

export const TOOL_VERSION = '1.1.0';
export const TOOL_NAME = 'Webin MCP Guard';
export const PUBLISHER = 'Webin Studio';

export const LINKS = Object.freeze({
  portal: 'https://webinstudio-plugins.github.io/webin-studio-products/#mcp-guard',
  vscodeMarketplace: 'https://marketplace.visualstudio.com/items?itemName=webin-studio.webin-mcp-guard',
  polarPro: 'https://buy.polar.sh/polar_cl_F4OL9JsOeBCUx5C12rX39E6rtABakB5QuoEPn0oB9b0',
  x402PackageRisk: 'https://webinstudio-x402-mcp-gateway.thenthenthen.workers.dev/v1/preview/package-risk-brief',
  repo: 'https://github.com/webinstudio-plugins/webin-mcp-guard',
});

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  none: 0,
});

export const RULES = Object.freeze({
  'MCP-SEC-001': {
    id: 'MCP-SEC-001',
    code: 'MCP_HARDCODED_SECRET',
    name: 'HardcodedMcpSecret',
    defaultSeverity: 'critical',
    securitySeverity: '9.5',
    shortDescription: 'Hardcoded API key, access token, or credential in MCP configuration',
    fullDescription:
      'Detects plaintext API keys, personal access tokens, private keys, Bearer tokens, and database credentials hardcoded in MCP config files. Replace with ${ENV_VAR} references and store secrets locally in an untracked .env file.',
    tags: ['security', 'secrets', 'mcp', 'external/cwe/cwe-798'],
  },
  'MCP-SEC-002': {
    id: 'MCP-SEC-002',
    code: 'MCP_HIGH_ENTROPY_SECRET',
    name: 'HighEntropyMcpSecret',
    defaultSeverity: 'high',
    securitySeverity: '8.2',
    shortDescription: 'High-entropy or sensitive credential value hardcoded in env/headers',
    fullDescription:
      'Detects high-entropy strings or sensitive credential fields inside MCP server env or headers blocks that appear to be hardcoded secrets instead of ${ENV_VAR} placeholders.',
    tags: ['security', 'secrets', 'mcp', 'external/cwe/cwe-798'],
  },
  'MCP-SEC-003': {
    id: 'MCP-SEC-003',
    code: 'MCP_DANGEROUS_FLAGS',
    name: 'DangerousPermissionBypassFlags',
    defaultSeverity: 'critical',
    securitySeverity: '9.1',
    shortDescription: 'Dangerous permission-bypass, sandbox-disable, or wildcard auto-approve flag',
    fullDescription:
      'Detects flags such as --dangerously-skip-permissions, --no-sandbox, --allow-all, or wildcard autoApprove:["*"] that disable agent execution guardrails.',
    tags: ['security', 'mcp', 'privilege-escalation', 'external/cwe/cwe-250'],
  },
  'MCP-SEC-004': {
    id: 'MCP-SEC-004',
    code: 'MCP_COMMAND_INJECTION',
    name: 'ShellCommandInjectionRisk',
    defaultSeverity: 'critical',
    securitySeverity: '9.4',
    shortDescription: 'Dangerous shell pipe execution, eval, or command injection vector in MCP server launch',
    fullDescription:
      'Detects remote script piping (curl | sh, wget | bash), eval execution, and unescaped shell metacharacters in MCP server commands or arguments.',
    tags: ['security', 'mcp', 'command-injection', 'external/cwe/cwe-78'],
  },
  'MCP-SEC-005': {
    id: 'MCP-SEC-005',
    code: 'MCP_WILDCARD_FILESYSTEM',
    name: 'WildcardFilesystemMount',
    defaultSeverity: 'high',
    securitySeverity: '8.0',
    shortDescription: 'Overly broad or wildcard filesystem mount exposed to MCP server',
    fullDescription:
      'Detects MCP filesystem mounts targeting root (/), home (~), full Windows drives (C:\\), wildcards (*), or sensitive credential directories (~/.ssh, ~/.aws, /etc).',
    tags: ['security', 'mcp', 'least-privilege', 'external/cwe/cwe-732'],
  },
  'MCP-SEC-006': {
    id: 'MCP-SEC-006',
    code: 'MCP_INSECURE_HTTP_URL',
    name: 'InsecureHttpMcpEndpoint',
    defaultSeverity: 'high',
    securitySeverity: '7.5',
    shortDescription: 'Unencrypted http:// or ws:// remote MCP server URL (non-localhost)',
    fullDescription:
      'Detects remote MCP server endpoints using unencrypted HTTP or WebSocket transport to non-localhost hosts, exposing tool payloads and authorization headers in transit.',
    tags: ['security', 'mcp', 'transport-security', 'external/cwe/cwe-319'],
  },
  'MCP-SEC-007': {
    id: 'MCP-SEC-007',
    code: 'MCP_UNPINNED_PACKAGE',
    name: 'UnpinnedMcpPackageExecution',
    defaultSeverity: 'medium',
    securitySeverity: '5.8',
    shortDescription: 'Unpinned npx/uvx/bunx MCP package execution (supply-chain risk)',
    fullDescription:
      'Detects auto-fetched MCP server packages (e.g. npx -y @scope/server) without an explicit immutable version pin, allowing silent upstream compromise or breaking schema drift.',
    tags: ['security', 'supply-chain', 'mcp', 'external/cwe/cwe-829'],
  },
  'MCP-GOV-008': {
    id: 'MCP-GOV-008',
    code: 'MCP_UNRESTRICTED_HIGH_PRIVILEGE',
    name: 'UnrestrictedHighPrivilegeServer',
    defaultSeverity: 'medium',
    securitySeverity: '5.5',
    shortDescription: 'Missing disabled/allowlist/read-only governance on high-privilege DB or shell MCP server',
    fullDescription:
      'Detects active database, shell, container, or cloud-admin MCP servers configured without explicit governance controls such as disabled:true, allowedTools allowlists, or read-only flags.',
    tags: ['security', 'governance', 'mcp', 'external/cwe/cwe-269'],
  },
  'MCP-FIN-009': {
    id: 'MCP-FIN-009',
    code: 'MCP_TOKEN_BLOAT',
    name: 'McpContextWindowTokenBloat',
    defaultSeverity: 'medium',
    securitySeverity: '4.0',
    shortDescription: 'MCP context-window token bloat (>4 active servers or >15,000 estimated tokens/turn)',
    fullDescription:
      'Detects MCP configurations that inject excessive tool-schema tokens into every LLM turn, inflating API spend and degrading agent tool-selection accuracy.',
    tags: ['finops', 'performance', 'mcp'],
  },
  'MCP-CFG-010': {
    id: 'MCP-CFG-010',
    code: 'MCP_CONFIG_SCHEMA_ERROR',
    name: 'McpConfigSchemaOrDriftError',
    defaultSeverity: 'high',
    securitySeverity: '6.0',
    shortDescription: 'Invalid MCP JSON schema, transport, command/URL, or cross-file server/tool drift',
    fullDescription:
      'Detects malformed JSON, missing servers/mcpServers root, invalid transport definitions, missing commands or URLs, and duplicate server or tool names across workspace configs.',
    tags: ['correctness', 'reliability', 'mcp'],
  },
});

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.idea',
  'vendor',
]);

const MCP_FILE_PATTERNS = [
  /(^|\/)mcp\.json$/i,
  /(^|\/)\.mcp\.json$/i,
  /(^|\/)mcp[-_]config\.json$/i,
  /(^|\/)\.vscode\/mcp\.json$/i,
  /(^|\/)\.cursor\/mcp\.json$/i,
  /(^|\/)\.windsurf\/mcp\.json$/i,
  /(^|\/)\.copilot\/mcp[-_]config\.json$/i,
  /(^|\/)claude_desktop_config\.json$/i,
  /(^|\/)[^/]*mcp[-_]?tools[^/]*\.json$/i,
];

/**
 * Secret token patterns ordered most-specific first (Anthropic before OpenAI!).
 */
const SECRET_PATTERNS = [
  {
    name: 'Anthropic API Key',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
    suggestedEnvName: 'ANTHROPIC_API_KEY',
  },
  {
    name: 'OpenAI API Key',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/,
    suggestedEnvName: 'OPENAI_API_KEY',
  },
  {
    name: 'GitHub Personal Access Token',
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gh[ousr]_[A-Za-z0-9]{36})\b/,
    suggestedEnvName: 'GITHUB_TOKEN',
  },
  {
    name: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    suggestedEnvName: 'AWS_ACCESS_KEY_ID',
  },
  {
    name: 'Stripe Live Key',
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/,
    suggestedEnvName: 'STRIPE_SECRET_KEY',
  },
  {
    name: 'Slack Token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
    suggestedEnvName: 'SLACK_TOKEN',
  },
  {
    name: 'Google / Gemini API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/,
    suggestedEnvName: 'GEMINI_API_KEY',
  },
  {
    name: 'Cloudflare API Token',
    regex: /\bcf_(?:api|pat|token|key)_[A-Za-z0-9_-]{16,}\b/i,
    suggestedEnvName: 'CLOUDFLARE_API_TOKEN',
  },
  {
    name: 'Private Key Block',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
    suggestedEnvName: 'MCP_PRIVATE_KEY',
  },
  {
    name: 'Database Connection String Password',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s/]+:(?!\$\{)[^@\s/]{4,}@[^\s"']+/i,
    suggestedEnvName: 'DATABASE_URL',
  },
  {
    name: 'Bearer Authorization Token',
    regex: /\bBearer\s+(?!\$\{)[A-Za-z0-9._~+/-]{20,}=*/i,
    suggestedEnvName: 'API_BEARER_TOKEN',
    preserveBearerPrefix: true,
  },
  {
    name: 'Basic Authorization Header',
    regex: /\bBasic\s+(?!\$\{)[A-Za-z0-9+/]{16,}=*/i,
    suggestedEnvName: 'API_BASIC_AUTH',
    preserveBasicPrefix: true,
  },
];

const SENSITIVE_KEY_NAME =
  /(api[_-]?key|secret|token|password|passwd|auth|credential|private[_-]?key|access[_-]?key|signing[_-]?key|cloudflare|cf[_-]?api|bearer|webhook[_-]?secret)/i;

const NON_SECRET_ENV_KEYS = new Set([
  'PATH',
  'HOME',
  'USER',
  'SHELL',
  'LANG',
  'LC_ALL',
  'TZ',
  'NODE_ENV',
  'NODE_OPTIONS',
  'PORT',
  'HOST',
  'HOSTNAME',
  'LOG_LEVEL',
  'DEBUG',
  'PYTHONPATH',
  'UV_CACHE_DIR',
  'NPM_CONFIG_LOGLEVEL',
  'NO_COLOR',
  'CI',
  'PWD',
  'TMPDIR',
  'TEMP',
  'TMP',
  'EDITOR',
]);

const PLACEHOLDER_VALUE =
  /^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|Bearer\s+\$\{[^}]+\}|Basic\s+\$\{[^}]+\}|<[^>]+>|YOUR_[A-Z0-9_]+|your_[a-z0-9_]+|REPLACE_ME|changeme|example[_a-z0-9-]*|test[_a-z0-9-]*|dummy[_a-z0-9-]*|xxx+|placeholder|\*+)$/i;

const DANGEROUS_FLAGS = [
  '--dangerously-skip-permissions',
  '--no-sandbox',
  '--disable-web-security',
  '--allow-all',
  '--yolo',
  '--trust-all-tools',
  '--auto-approve-all',
  '--bypass-permissions',
  '--skip-permissions',
  '--allow-root',
];

const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'cmd', 'cmd.exe', 'powershell', 'pwsh']);
const PACKAGE_RUNNERS = new Set(['npx', 'pnpx', 'bunx', 'uvx']);
const FLOATING_TAGS = new Set(['latest', 'next', 'canary', 'beta', 'alpha', 'rc', '*', 'edge', 'nightly']);
const VALID_TRANSPORTS = new Set(['stdio', 'http', 'sse', 'streamable-http', 'streamableHttp']);

const HIGH_PRIVILEGE_PATTERN =
  /\b(postgres|postgresql|mysql|mariadb|mssql|sqlserver|sqlite|mongo|mongodb|redis|supabase|prisma|clickhouse|snowflake|bigquery|dynamodb|cockroachdb|shell|bash|zsh|terminal|exec|powershell|pwsh|ssh|docker|kubernetes|k8s|kubectl|desktop-commander|computer-use|terraform|pulumi|stripe)\b/i;

const READONLY_FLAGS = new Set([
  '--read-only',
  '--readonly',
  '-ro',
  '--safe-mode',
  '--allowed-tools',
  '--allow-tools',
]);

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function toPosix(p) {
  return p.replace(/\\/g, '/');
}

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function countCharClasses(str) {
  let classes = 0;
  if (/[a-z]/.test(str)) classes++;
  if (/[A-Z]/.test(str)) classes++;
  if (/[0-9]/.test(str)) classes++;
  if (/[^A-Za-z0-9]/.test(str)) classes++;
  return classes;
}

function looksLikePathOrUrl(val) {
  if (/^(https?|wss?|file):\/\//i.test(val)) return true;
  if (/^([A-Za-z]:[\\/]|\/|~\/|\.\.?[\\/])/.test(val)) return true;
  if (/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(val)) return true;
  return false;
}

function isPlaceholderValue(val) {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_VALUE.test(trimmed)) return true;
  // Contains an env interpolation reference like "${API_KEY}" or "${env:API_KEY}"
  if (/\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}/.test(trimmed) && !/\bsk-|ghp_|AKIA|AIza|xox|sk_live_/.test(trimmed)) {
    return true;
  }
  return false;
}

function normalizeEnvVarName(rawKey, fallbackName, serverName) {
  if (typeof rawKey === 'string' && /^[A-Z][A-Z0-9_]{2,}$/.test(rawKey)) {
    return rawKey;
  }
  if (fallbackName && /^[A-Z][A-Z0-9_]{2,}$/.test(fallbackName)) {
    return fallbackName;
  }
  const combined = rawKey && !/^(authorization|x-api-key|api-key)$/i.test(rawKey)
    ? rawKey
    : `${serverName || 'MCP'}_${rawKey || 'SECRET'}`;
  const cleaned = combined
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned || /^[0-9]/.test(cleaned)) {
    return `MCP_${cleaned || 'SECRET'}`;
  }
  return cleaned;
}

function findSpanForSubstring(content, needle, startFrom = 0) {
  const idx = needle ? content.indexOf(needle, startFrom) : -1;
  if (idx === -1) {
    return { line: 1, column: 1, endLine: 1, endColumn: 2 };
  }
  const before = content.slice(0, idx);
  const lines = before.split('\n');
  const line = lines.length; // 1-based
  const column = lines[lines.length - 1].length + 1; // 1-based
  const needleLines = needle.split('\n');
  const endLine = line + needleLines.length - 1;
  const endColumn =
    needleLines.length === 1
      ? column + needle.length
      : needleLines[needleLines.length - 1].length + 1;
  return { line, column, endLine, endColumn };
}

function findSpanForKey(content, key, startFrom = 0) {
  return findSpanForSubstring(content, `"${key}"`, startFrom);
}

function findSpanNearServer(content, serverName, targetNeedle) {
  const srvIdx = serverName ? content.indexOf(`"${serverName}"`) : -1;
  const startFrom = srvIdx >= 0 ? srvIdx : 0;
  const found = findSpanForSubstring(content, targetNeedle, startFrom);
  if (found.line === 1 && found.column === 1 && startFrom > 0) {
    return findSpanForSubstring(content, targetNeedle, 0);
  }
  return found;
}

/**
 * Defense-in-depth redactor ensuring raw secret literals never appear in any output string.
 */
export function redactSecretText(text) {
  if (typeof text !== 'string') return '';
  let out = text;
  for (const pattern of SECRET_PATTERNS) {
    const globalRe = new RegExp(pattern.regex.source, pattern.regex.flags.includes('i') ? 'gi' : 'g');
    out = out.replace(globalRe, (match) => {
      if (pattern.preserveBearerPrefix) return 'Bearer [REDACTED]';
      if (pattern.preserveBasicPrefix) return 'Basic [REDACTED]';
      return '[REDACTED]';
    });
  }
  return out;
}

export function isMcpConfigFilename(relPosixPath) {
  return MCP_FILE_PATTERNS.some((re) => re.test(relPosixPath));
}

/**
 * Recursively discovers all MCP configuration files under targetPath.
 */
export function discoverMcpConfigs(targetPath) {
  const absTarget = path.resolve(targetPath || '.');
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${absTarget}`);
  }

  const stat = fs.statSync(absTarget);
  if (stat.isFile()) {
    return {
      rootDir: path.dirname(absTarget),
      files: [absTarget],
    };
  }

  const discovered = [];
  const visitedDirs = new Set();

  function walk(currentDir) {
    let real;
    try {
      real = fs.realpathSync(currentDir);
    } catch {
      return;
    }
    if (visitedDirs.has(real)) return;
    visitedDirs.add(real);

    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(fullPath);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.json')) {
        const relPosix = toPosix(path.relative(absTarget, fullPath));
        if (isMcpConfigFilename(relPosix)) {
          discovered.push(fullPath);
        }
      }
    }
  }

  walk(absTarget);
  discovered.sort((a, b) => toPosix(path.relative(absTarget, a)).localeCompare(toPosix(path.relative(absTarget, b))));
  return { rootDir: absTarget, files: discovered };
}

function classifySecretValue(keyName, value, serverName) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || isPlaceholderValue(trimmed)) return null;

  // 1. Exact high-confidence provider secret patterns
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.regex.test(trimmed)) {
      const envVar = normalizeEnvVarName(keyName, pattern.suggestedEnvName, serverName);
      let replacement = `\${${envVar}}`;
      if (/^Bearer\s+/i.test(trimmed)) {
        replacement = `Bearer \${${envVar}}`;
      } else if (/^Basic\s+/i.test(trimmed)) {
        replacement = `Basic \${${envVar}}`;
      } else if (/^https?:\/\//i.test(trimmed)) {
        replacement = trimmed.replace(pattern.regex, `\${${envVar}}`);
      }
      return {
        ruleId: 'MCP-SEC-001',
        severity: 'critical',
        patternName: pattern.name,
        envVar,
        replacement,
      };
    }
  }

  // 2. High-entropy / sensitive-key secret heuristic in env or headers
  const upperKey = String(keyName || '').toUpperCase();
  if (NON_SECRET_ENV_KEYS.has(upperKey)) return null;
  if (looksLikePathOrUrl(trimmed)) return null;

  const isSensitiveKey = SENSITIVE_KEY_NAME.test(String(keyName || ''));
  const hasWhitespace = /\s/.test(trimmed);

  // Special case: Bearer / Authorization header with non-placeholder short-ish token
  if (isSensitiveKey && /^Bearer\s+[^\s]{12,}$/i.test(trimmed)) {
    const envVar = normalizeEnvVarName(keyName, 'API_BEARER_TOKEN', serverName);
    return {
      ruleId: 'MCP-SEC-002',
      severity: 'high',
      patternName: 'Sensitive Bearer Credential',
      envVar,
      replacement: `Bearer \${${envVar}}`,
    };
  }

  if (isSensitiveKey && !hasWhitespace && trimmed.length >= 16) {
    const envVar = normalizeEnvVarName(keyName, null, serverName);
    return {
      ruleId: 'MCP-SEC-002',
      severity: 'high',
      patternName: 'Sensitive Credential Value',
      envVar,
      replacement: `\${${envVar}}`,
    };
  }

  const looksLikeHostnameOrKebab =
    /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(trimmed) ||
    /^[a-z0-9]+(-[a-z0-9]+)+$/.test(trimmed);

  if (
    !hasWhitespace &&
    !looksLikeHostnameOrKebab &&
    trimmed.length >= 28 &&
    countCharClasses(trimmed) >= 3 &&
    shannonEntropy(trimmed) >= 4.1
  ) {
    const envVar = normalizeEnvVarName(keyName, null, serverName);
    return {
      ruleId: 'MCP-SEC-002',
      severity: 'high',
      patternName: 'High-Entropy Secret',
      envVar,
      replacement: `\${${envVar}}`,
    };
  }

  return null;
}

function isPinnedRegistryPackage(pkg, runner) {
  if (!pkg || pkg.startsWith('-') || looksLikePathOrUrl(pkg)) {
    return true; // not a registry package identifier
  }
  if (runner === 'uvx') {
    if (pkg.includes('==')) {
      const ver = pkg.split('==')[1]?.trim();
      return Boolean(ver && !FLOATING_TAGS.has(ver.toLowerCase()));
    }
    if (pkg.includes('@')) {
      const ver = pkg.slice(pkg.lastIndexOf('@') + 1).trim();
      return Boolean(ver && !FLOATING_TAGS.has(ver.toLowerCase()));
    }
    return false;
  }

  // npm / npx / pnpx / bunx package specifier
  if (pkg.startsWith('@')) {
    const slashIdx = pkg.indexOf('/');
    if (slashIdx === -1) return true;
    const afterScope = pkg.slice(slashIdx + 1);
    const atIdx = afterScope.indexOf('@');
    if (atIdx === -1) return false;
    const ver = afterScope.slice(atIdx + 1).trim();
    return Boolean(ver && !FLOATING_TAGS.has(ver.toLowerCase()));
  }

  const atIdx = pkg.indexOf('@');
  if (atIdx === -1) return false;
  const ver = pkg.slice(atIdx + 1).trim();
  return Boolean(ver && !FLOATING_TAGS.has(ver.toLowerCase()));
}

function extractRunnerPackages(command, args) {
  const baseCmd = path.basename(String(command || '')).replace(/\.(exe|cmd|bat)$/i, '').toLowerCase();
  const packages = [];

  if (PACKAGE_RUNNERS.has(baseCmd)) {
    let skipNext = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (skipNext) {
        skipNext = false;
        continue;
      }
      if (arg === '--') break;
      if (arg === '-p' || arg === '--package' || arg === '--from') {
        const nextPkg = args[i + 1];
        if (nextPkg && !nextPkg.startsWith('-')) {
          packages.push({ pkg: nextPkg, runner: baseCmd, rawArg: nextPkg });
          skipNext = true;
        }
        continue;
      }
      if (arg.startsWith('--package=') || arg.startsWith('--from=')) {
        const val = arg.slice(arg.indexOf('=') + 1);
        if (val) packages.push({ pkg: val, runner: baseCmd, rawArg: arg });
        continue;
      }
      if (arg.startsWith('-')) continue;
      // First positional arg is the package executed by npx/uvx/bunx/pnpx
      packages.push({ pkg: arg, runner: baseCmd, rawArg: arg });
      break;
    }
  } else if ((baseCmd === 'npm' && args[0] === 'exec') || ((baseCmd === 'pnpm' || baseCmd === 'yarn') && args[0] === 'dlx')) {
    for (let i = 1; i < args.length; i++) {
      const arg = args[i];
      if (arg === '--') continue;
      if (arg.startsWith('-')) continue;
      packages.push({ pkg: arg, runner: baseCmd, rawArg: arg });
      break;
    }
  }

  return packages;
}

function isWildcardFilesystemArg(arg) {
  if (typeof arg !== 'string') return null;
  const trimmed = arg.trim();
  if (!trimmed || trimmed.startsWith('-') || /^(https?|wss?):\/\//i.test(trimmed)) return null;
  // Ignore scoped npm packages like @modelcontextprotocol/server-filesystem
  if (/^@[a-z0-9._-]+\/[a-z0-9._-]+/i.test(trimmed)) return null;

  if (trimmed === '/' || trimmed === '\\') return 'Root filesystem mount ("/")';
  if (trimmed === '~' || trimmed === '~/' || trimmed === '~\\' || trimmed === '$HOME' || trimmed === '${HOME}' || /^%USERPROFILE%$/i.test(trimmed)) {
    return `Full home directory mount ("${trimmed}")`;
  }
  if (/^[A-Za-z]:[\\/]?$/.test(trimmed)) {
    return `Full Windows drive mount ("${trimmed}")`;
  }
  if (/^(\*+|\*\*|\/\*|[A-Za-z]:[\\/]\*)$/.test(trimmed)) {
    return `Wildcard filesystem mount ("${trimmed}")`;
  }
  if (/^(\/(?:etc|root|var|usr|System)\/?|C:[\\/](?:Windows|Users)[\\/]?)$/i.test(trimmed)) {
    return `Sensitive system directory mount ("${trimmed}")`;
  }
  if (/(^|[\\/])\.(ssh|aws|gnupg|kube)([\\/]|$)/i.test(trimmed)) {
    return `Sensitive credential directory mount ("${trimmed}")`;
  }
  return null;
}

function checkInsecureUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!/^(http|ws):\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (LOOPBACK_HOSTS.has(host) || host.endsWith('.localhost')) {
      return null;
    }
    return {
      protocol: parsed.protocol.replace(':', ''),
      host: parsed.host,
    };
  } catch {
    return null;
  }
}

function hasServerGovernance(srv, args) {
  if (srv.disabled === true || srv.enabled === false) return true;
  if (srv.readOnly === true || srv.readonly === true) return true;
  if (typeof srv.mode === 'string' && /^read[-_]?only$/i.test(srv.mode)) return true;

  const allowFields = ['allowedTools', 'includeTools', 'toolFilter', 'allowlist'];
  for (const field of allowFields) {
    const val = srv[field];
    if (Array.isArray(val) && val.length > 0 && !val.includes('*')) return true;
    if (val && typeof val === 'object' && !Array.isArray(val) && Object.keys(val).length > 0) return true;
  }

  const blockFields = ['disabledTools', 'blockedTools', 'excludeTools'];
  for (const field of blockFields) {
    if (Array.isArray(srv[field]) && srv[field].length > 0) return true;
  }

  if (srv.permissions && typeof srv.permissions === 'object') return true;

  for (const arg of args) {
    const lower = String(arg).toLowerCase();
    if (READONLY_FLAGS.has(lower) || lower.startsWith('--allowed-tools=') || lower.startsWith('--read-only=')) {
      return true;
    }
  }

  return false;
}

function makeFinding({
  ruleId,
  severity,
  file,
  relFile,
  server,
  location,
  line,
  column,
  endLine,
  endColumn,
  message,
  remediation,
  fixable = false,
  fixMeta = null,
}) {
  const rule = RULES[ruleId];
  return {
    ruleId,
    code: rule.code,
    severity: severity || rule.defaultSeverity,
    file,
    relFile,
    server: server || null,
    location: location || null,
    line: Math.max(1, line || 1),
    column: Math.max(1, column || 1),
    endLine: Math.max(1, endLine || line || 1),
    endColumn: Math.max(1, endColumn || (column || 1) + 1),
    message: redactSecretText(message),
    remediation: redactSecretText(remediation),
    fixable,
    fixMeta, // NOTE: never contains raw secret value
  };
}

function detectJsonIndent(rawContent) {
  const match = rawContent.match(/\n([ \t]+)"/);
  return match ? match[1] : '  ';
}

function detectEol(rawContent) {
  return rawContent.includes('\r\n') ? '\r\n' : '\n';
}

/**
 * Audits a single MCP config file.
 * Returns parsed metadata, findings, and optional internal secret fix descriptors.
 */
export function auditSingleFile(filePath, rawContent, options = {}) {
  const rootDir = options.rootDir || path.dirname(filePath);
  const relFile = toPosix(path.relative(rootDir, filePath)) || path.basename(filePath);
  const maxServers = Number(options.maxServers ?? 4);
  const tokenThreshold = Number(options.tokenThreshold ?? 15_000);

  const findings = [];
  const servers = [];
  const fixTargets = [];

  let root;
  try {
    root = JSON.parse(rawContent);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    findings.push(
      makeFinding({
        ruleId: 'MCP-CFG-010',
        severity: 'high',
        file: filePath,
        relFile,
        line: 1,
        column: 1,
        message: `Invalid JSON syntax in ${relFile}: ${errMsg}`,
        remediation: 'Fix JSON syntax errors (trailing commas, unquoted keys, or unclosed braces).',
      })
    );
    const rawTok = estimateTokens(rawContent);
    return {
      filePath,
      relFile,
      servers,
      findings,
      fixTargets,
      activeServerCount: 0,
      disabledServerCount: 0,
      estimatedTokens: rawTok,
      rawConfigTokens: rawTok,
      parsedJson: null,
    };
  }

  if (!root || typeof root !== 'object' || Array.isArray(root)) {
    findings.push(
      makeFinding({
        ruleId: 'MCP-CFG-010',
        severity: 'high',
        file: filePath,
        relFile,
        line: 1,
        column: 1,
        message: `MCP config root in ${relFile} must be a JSON object.`,
        remediation: 'Wrap server definitions inside a root JSON object with "mcpServers" or "servers".',
      })
    );
    const rawTok = estimateTokens(rawContent);
    return {
      filePath,
      relFile,
      servers,
      findings,
      fixTargets,
      activeServerCount: 0,
      disabledServerCount: 0,
      estimatedTokens: rawTok,
      rawConfigTokens: rawTok,
      parsedJson: null,
    };
  }

  // Handle standalone MCP tools manifests (extension v1.1.0 parity)
  if (Array.isArray(root.tools) && !('mcpServers' in root) && !('servers' in root)) {
    const toolTokens = estimateJsonTokens(root.tools);
    if (toolTokens > tokenThreshold) {
      findings.push(
        makeFinding({
          ruleId: 'MCP-FIN-009',
          severity: 'medium',
          file: filePath,
          relFile,
          line: 1,
          column: 1,
          message: `Tool manifest ${relFile} injects ~${toolTokens.toLocaleString()} tokens per turn (threshold: ${tokenThreshold.toLocaleString()}).`,
          remediation: 'Trim verbose tool descriptions or split tools into focused manifests.',
        })
      );
    }
    return {
      filePath,
      relFile,
      servers,
      findings,
      fixTargets,
      activeServerCount: 0,
      disabledServerCount: 0,
      estimatedTokens: toolTokens,
      rawConfigTokens: estimateTokens(rawContent),
      parsedJson: root,
    };
  }

  const containerKey =
    'mcpServers' in root ? 'mcpServers' : 'servers' in root ? 'servers' : null;

  if (!containerKey) {
    findings.push(
      makeFinding({
        ruleId: 'MCP-CFG-010',
        severity: 'medium',
        file: filePath,
        relFile,
        line: 1,
        column: 1,
        message: `MCP config ${relFile} is missing a top-level "mcpServers" or "servers" object.`,
        remediation: 'Add a top-level "mcpServers" (Cursor/Claude) or "servers" (VS Code) object.',
      })
    );
    const rawTok = estimateTokens(rawContent);
    return {
      filePath,
      relFile,
      servers,
      findings,
      fixTargets,
      activeServerCount: 0,
      disabledServerCount: 0,
      estimatedTokens: rawTok,
      rawConfigTokens: rawTok,
      parsedJson: root,
    };
  }

  const rawServers = root[containerKey];
  if (!rawServers || typeof rawServers !== 'object' || Array.isArray(rawServers)) {
    const span = findSpanForKey(rawContent, containerKey);
    findings.push(
      makeFinding({
        ruleId: 'MCP-CFG-010',
        severity: 'high',
        file: filePath,
        relFile,
        ...span,
        message: `"${containerKey}" in ${relFile} must be a JSON object mapping server names to configs.`,
        remediation: `Define "${containerKey}" as a key-value map of MCP server configurations.`,
      })
    );
    const rawTok = estimateTokens(rawContent);
    return {
      filePath,
      relFile,
      servers,
      findings,
      fixTargets,
      activeServerCount: 0,
      disabledServerCount: 0,
      estimatedTokens: rawTok,
      rawConfigTokens: rawTok,
      parsedJson: root,
    };
  }

  let activeServerCount = 0;
  let disabledServerCount = 0;

  for (const [serverName, srv] of Object.entries(rawServers)) {
    const serverSpan = findSpanForKey(rawContent, serverName);
    if (!srv || typeof srv !== 'object' || Array.isArray(srv)) {
      findings.push(
        makeFinding({
          ruleId: 'MCP-CFG-010',
          severity: 'high',
          file: filePath,
          relFile,
          server: serverName,
          ...serverSpan,
          message: `Server "${serverName}" in ${relFile} must be a JSON object.`,
          remediation: `Configure "${serverName}" with a valid "command" (stdio) or "url" (remote HTTP/SSE).`,
        })
      );
      continue;
    }

    const isDisabled = srv.disabled === true || srv.enabled === false;
    if (isDisabled) disabledServerCount++;
    else activeServerCount++;

    // Transport & schema validation (extension v1.1.0 parity)
    const rawType = typeof srv.type === 'string' ? srv.type : typeof srv.transport === 'string' ? srv.transport : undefined;
    let transport = 'stdio';
    if (rawType !== undefined) {
      if (!VALID_TRANSPORTS.has(rawType)) {
        const span = findSpanNearServer(rawContent, serverName, `"${rawType}"`);
        findings.push(
          makeFinding({
            ruleId: 'MCP-CFG-010',
            severity: 'high',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.type`,
            ...span,
            message: `Server "${serverName}" has invalid transport "${rawType}". Expected stdio, http, sse, or streamable-http.`,
            remediation: 'Set "type" to "stdio", "http", "sse", or "streamable-http".',
          })
        );
        transport = 'unknown';
      } else {
        transport = rawType === 'streamableHttp' ? 'streamable-http' : rawType;
      }
    } else if ((typeof srv.url === 'string' || typeof srv.serverUrl === 'string') && !srv.command) {
      transport = 'http';
    }

    const isRemote = transport === 'http' || transport === 'sse' || transport === 'streamable-http';
    const remoteUrl = typeof srv.url === 'string' ? srv.url : typeof srv.serverUrl === 'string' ? srv.serverUrl : undefined;

    if (isRemote) {
      if (typeof remoteUrl !== 'string' || !/^(https?|wss?):\/\/\S+$/i.test(remoteUrl.trim())) {
        findings.push(
          makeFinding({
            ruleId: 'MCP-CFG-010',
            severity: 'high',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.url`,
            ...serverSpan,
            message: `Remote MCP server "${serverName}" (${transport}) requires a valid https:// URL.`,
            remediation: 'Set "url" to an encrypted https:// endpoint.',
          })
        );
      } else {
        // Rule 6: Insecure http:// or ws:// URL (non-localhost)
        const insecure = checkInsecureUrl(remoteUrl);
        if (insecure) {
          const span = findSpanNearServer(rawContent, serverName, `"${remoteUrl}"`);
          findings.push(
            makeFinding({
              ruleId: 'MCP-SEC-006',
              severity: 'high',
              file: filePath,
              relFile,
              server: serverName,
              location: `${serverName}.url`,
              ...span,
              message: `Unencrypted remote MCP endpoint "${insecure.protocol}://${insecure.host}" configured for server "${serverName}".`,
              remediation: `Switch "${serverName}.url" to encrypted ${insecure.protocol === 'ws' ? 'wss://' : 'https://'} transport.`,
            })
          );
        }
        // Check secrets embedded in URL (e.g. ?api_key=sk-... or basic auth)
        const urlSecret = classifySecretValue('MCP_SERVER_URL', remoteUrl, serverName);
        if (urlSecret) {
          const span = findSpanNearServer(rawContent, serverName, `"${remoteUrl}"`);
          findings.push(
            makeFinding({
              ruleId: urlSecret.ruleId,
              severity: urlSecret.severity,
              file: filePath,
              relFile,
              server: serverName,
              location: `${serverName}.url`,
              ...span,
              message: `Hardcoded ${urlSecret.patternName} detected in "${serverName}.url" (value redacted).`,
              remediation: `Move the credential out of "${serverName}.url" into "\${${urlSecret.envVar}}" or run \`npx webin-mcp-guard --fix\`.`,
              fixable: true,
              fixMeta: { envVar: urlSecret.envVar },
            })
          );
          fixTargets.push({
            containerKey,
            serverName,
            section: 'url',
            key: typeof srv.url === 'string' ? 'url' : 'serverUrl',
            envVar: urlSecret.envVar,
            replacement: urlSecret.replacement,
          });
        }
      }
    } else if (transport === 'stdio') {
      if (typeof srv.command !== 'string' || !srv.command.trim()) {
        findings.push(
          makeFinding({
            ruleId: 'MCP-CFG-010',
            severity: 'high',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.command`,
            ...serverSpan,
            message: `Stdio MCP server "${serverName}" is missing a non-empty "command" string.`,
            remediation: 'Specify a valid executable in "command" (e.g. "npx", "node", "uvx").',
          })
        );
      }
    }

    const command = typeof srv.command === 'string' ? srv.command.trim() : '';
    const args = Array.isArray(srv.args) ? srv.args.filter((a) => typeof a === 'string') : [];

    // Rule 1 & 2: Hardcoded secrets & high-entropy secrets in env and headers
    for (const sectionName of ['env', 'headers']) {
      const section = srv[sectionName];
      if (!section || typeof section !== 'object' || Array.isArray(section)) continue;
      for (const [k, v] of Object.entries(section)) {
        if (typeof v !== 'string') continue;
        const secretMatch = classifySecretValue(k, v, serverName);
        if (secretMatch) {
          const span = findSpanNearServer(rawContent, serverName, `"${k}"`);
          findings.push(
            makeFinding({
              ruleId: secretMatch.ruleId,
              severity: secretMatch.severity,
              file: filePath,
              relFile,
              server: serverName,
              location: `${serverName}.${sectionName}.${k}`,
              ...span,
              message: `Hardcoded ${secretMatch.patternName} detected in "${serverName}.${sectionName}.${k}" (value redacted).`,
              remediation: `Replace with "${secretMatch.replacement}" and set ${secretMatch.envVar} in your local .env file (or run \`npx webin-mcp-guard --fix\`).`,
              fixable: true,
              fixMeta: { envVar: secretMatch.envVar },
            })
          );
          fixTargets.push({
            containerKey,
            serverName,
            section: sectionName,
            key: k,
            envVar: secretMatch.envVar,
            replacement: secretMatch.replacement,
          });
        }
      }
    }

    // Also scan args for hardcoded known provider secrets (e.g. DB URI or --token sk-...)
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (isPlaceholderValue(arg)) continue;
      let matchedArgSecret = null;
      for (const pattern of SECRET_PATTERNS) {
        if (pattern.regex.test(arg)) {
          const prevFlag = i > 0 && args[i - 1].startsWith('-') ? args[i - 1].replace(/^-+/, '') : '';
          const envVar = normalizeEnvVarName(prevFlag, pattern.suggestedEnvName, serverName);
          const eqIdx = arg.indexOf('=');
          let replacement = `\${${envVar}}`;
          if (eqIdx > 0 && arg.startsWith('-')) {
            replacement = `${arg.slice(0, eqIdx + 1)}\${${envVar}}`;
          } else if (pattern.preserveBearerPrefix && /^Bearer\s+/i.test(arg)) {
            replacement = `Bearer \${${envVar}}`;
          }
          matchedArgSecret = {
            patternName: pattern.name,
            envVar,
            replacement,
          };
          break;
        }
      }
      if (matchedArgSecret) {
        const span = findSpanNearServer(rawContent, serverName, `"args"`);
        findings.push(
          makeFinding({
            ruleId: 'MCP-SEC-001',
            severity: 'critical',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.args[${i}]`,
            ...span,
            message: `Hardcoded ${matchedArgSecret.patternName} detected in "${serverName}.args[${i}]" (value redacted).`,
            remediation: `Replace with "${matchedArgSecret.replacement}" and provide ${matchedArgSecret.envVar} via environment variables (or run \`npx webin-mcp-guard --fix\`).`,
            fixable: true,
            fixMeta: { envVar: matchedArgSecret.envVar },
          })
        );
        fixTargets.push({
          containerKey,
          serverName,
          section: 'args',
          index: i,
          envVar: matchedArgSecret.envVar,
          replacement: matchedArgSecret.replacement,
        });
      }
    }

    // Rule 3: Dangerous permission-bypass flags & wildcard autoApprove
    const allTokens = [command, ...args];
    for (const token of allTokens) {
      const lower = token.toLowerCase();
      for (const flag of DANGEROUS_FLAGS) {
        if (lower === flag || lower.startsWith(`${flag}=`) || lower.includes(` ${flag}`)) {
          const span = findSpanNearServer(rawContent, serverName, flag);
          findings.push(
            makeFinding({
              ruleId: 'MCP-SEC-003',
              severity: 'critical',
              file: filePath,
              relFile,
              server: serverName,
              location: `${serverName}.args`,
              ...span,
              message: `Dangerous flag "${flag}" enabled on MCP server "${serverName}".`,
              remediation: `Remove "${flag}" from "${serverName}" to preserve sandbox and user-approval guardrails.`,
            })
          );
          break;
        }
      }
    }

    for (const autoField of ['autoApprove', 'alwaysAllow']) {
      if (Array.isArray(srv[autoField]) && srv[autoField].includes('*')) {
        const span = findSpanNearServer(rawContent, serverName, `"${autoField}"`);
        findings.push(
          makeFinding({
            ruleId: 'MCP-SEC-003',
            severity: 'critical',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.${autoField}`,
            ...span,
            message: `Wildcard "${autoField}: ["*"]" blindly auto-approves every tool call on server "${serverName}".`,
            remediation: `Replace "*" in "${autoField}" with an explicit list of low-risk read-only tool names.`,
          })
        );
      }
    }

    // Rule 4: Command injection / curl | sh / eval / shell chaining
    const baseCmd = path.basename(command).replace(/\.(exe|cmd|bat)$/i, '').toLowerCase();
    const combinedCmd = [command, ...args].join(' ');
    let commandInjectionFlagged = false;

    if (/\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z|da)?sh\b|\b(?:curl|wget)\b[^|]*\|\s*(?:node|python3?|perl|ruby|pwsh|powershell)\b/i.test(combinedCmd)) {
      commandInjectionFlagged = true;
      const span = findSpanNearServer(rawContent, serverName, `"command"`);
      findings.push(
        makeFinding({
          ruleId: 'MCP-SEC-004',
          severity: 'critical',
          file: filePath,
          relFile,
          server: serverName,
          location: `${serverName}.command`,
          ...span,
          message: `Remote pipe-to-shell execution (curl/wget | sh) detected in MCP server "${serverName}".`,
          remediation: 'Never pipe remote scripts into a shell in MCP configs. Use a version-pinned package or verified local binary.',
        })
      );
    }

    if (!commandInjectionFlagged && (baseCmd === 'eval' || /(?:^|[\s;&|`(])eval\s+/i.test(combinedCmd))) {
      commandInjectionFlagged = true;
      const span = findSpanNearServer(rawContent, serverName, 'eval');
      findings.push(
        makeFinding({
          ruleId: 'MCP-SEC-004',
          severity: 'critical',
          file: filePath,
          relFile,
          server: serverName,
          location: `${serverName}.command`,
          ...span,
          message: `Dynamic "eval" execution detected in MCP server "${serverName}".`,
          remediation: 'Remove dynamic eval invocation and launch a static, audited MCP server binary directly.',
        })
      );
    }

    if (!commandInjectionFlagged && SHELL_INTERPRETERS.has(baseCmd)) {
      const hasShellMeta = args.some((a) => /[;&|`]|(\$\()/.test(a));
      const hasExecFlag = args.some((a) => /^(-c|\/c|-command|-encodedcommand|-enc)$/i.test(a));
      if (hasShellMeta || hasExecFlag) {
        commandInjectionFlagged = true;
        const span = findSpanNearServer(rawContent, serverName, `"${command}"`);
        findings.push(
          makeFinding({
            ruleId: 'MCP-SEC-004',
            severity: 'critical',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.command`,
            ...span,
            message: `Shell interpreter "${baseCmd}" invoked with inline command/metacharacters in server "${serverName}".`,
            remediation: `Invoke the target MCP server binary directly without wrapping in "${baseCmd} -c" or shell operators.`,
          })
        );
      }
    }

    // Rule 5: Wildcard / overly broad filesystem mounts
    for (let i = 0; i < args.length; i++) {
      const fsRisk = isWildcardFilesystemArg(args[i]);
      if (fsRisk) {
        const span = findSpanNearServer(rawContent, serverName, JSON.stringify(args[i]));
        findings.push(
          makeFinding({
            ruleId: 'MCP-SEC-005',
            severity: 'high',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.args[${i}]`,
            ...span,
            message: `${fsRisk} exposed to MCP server "${serverName}".`,
            remediation: 'Scope filesystem access strictly to the project workspace directory (e.g. "./src" or "${workspaceFolder}").',
          })
        );
      }
    }

    // Also check insecure http:// URL passed inside args (e.g. npx mcp-remote http://...)
    for (let i = 0; i < args.length; i++) {
      const insecureArgUrl = checkInsecureUrl(args[i]);
      if (insecureArgUrl) {
        const span = findSpanNearServer(rawContent, serverName, `"${args[i]}"`);
        findings.push(
          makeFinding({
            ruleId: 'MCP-SEC-006',
            severity: 'high',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.args[${i}]`,
            ...span,
            message: `Unencrypted remote MCP URL "${insecureArgUrl.protocol}://${insecureArgUrl.host}" passed in args for server "${serverName}".`,
            remediation: `Use encrypted ${insecureArgUrl.protocol === 'ws' ? 'wss://' : 'https://'} for non-localhost MCP endpoints.`,
          })
        );
      }
    }

    // Rule 7: Unpinned npx / uvx / bunx / pnpx package execution
    const runnerPackages = extractRunnerPackages(command, args);
    for (const { pkg, runner, rawArg } of runnerPackages) {
      if (!isPinnedRegistryPackage(pkg, runner)) {
        const span = findSpanNearServer(rawContent, serverName, `"${rawArg}"`);
        const pinExample = runner === 'uvx' ? `${pkg.split('@')[0]}==1.0.0` : `${pkg.replace(/@(latest|next|canary|beta|alpha|rc|\*)$/i, '')}@1.0.0`;
        findings.push(
          makeFinding({
            ruleId: 'MCP-SEC-007',
            severity: 'medium',
            file: filePath,
            relFile,
            server: serverName,
            location: `${serverName}.args`,
            ...span,
            message: `Unpinned ${runner} package "${pkg}" in server "${serverName}" executes mutable upstream code on every launch.`,
            remediation: `Pin an explicit immutable version (e.g. "${pinExample}") and audit package risk before upgrading.`,
          })
        );
      }
    }

    // Rule 8: Missing disabled / allowlist / read-only governance on high-privilege DB/shell servers
    const serverFingerprint = [serverName, command, ...args, remoteUrl || ''].join(' ');
    if (!isDisabled && HIGH_PRIVILEGE_PATTERN.test(serverFingerprint) && !hasServerGovernance(srv, args)) {
      findings.push(
        makeFinding({
          ruleId: 'MCP-GOV-008',
          severity: 'medium',
          file: filePath,
          relFile,
          server: serverName,
          location: `${serverName}`,
          ...serverSpan,
          message: `High-privilege server "${serverName}" has no "disabled", "allowedTools" allowlist, or "--read-only" governance configured.`,
          remediation: `Set "disabled": true when idle, add an explicit "allowedTools" allowlist, or pass "--read-only" for database servers.`,
        })
      );
    }

    // Estimate per-server tool-schema context token tax
    const tokenInfo = estimateServerSchemaTokens(serverName, srv);
    servers.push({
      name: serverName,
      transport,
      disabled: isDisabled,
      command: command || null,
      url: remoteUrl ? redactSecretText(remoteUrl) : null,
      configTokens: tokenInfo.configTokens,
      estimatedTokens: tokenInfo.runtimeTokens,
      estimatedTools: tokenInfo.estimatedTools,
      profile: tokenInfo.matchedProfile,
      line: serverSpan.line,
    });
  }

  const rawConfigTokens = estimateTokens(rawContent);
  const fileEstimatedTokens = servers.reduce((sum, s) => sum + s.estimatedTokens, 0);

  // Rule 9: Context-window token bloat (>4 active servers or >15,000 estimated tokens/turn)
  if (activeServerCount > maxServers || fileEstimatedTokens > tokenThreshold) {
    const reasons = [];
    if (activeServerCount > maxServers) {
      reasons.push(`${activeServerCount} active MCP servers (recommended max: ${maxServers})`);
    }
    if (fileEstimatedTokens > tokenThreshold) {
      reasons.push(`~${fileEstimatedTokens.toLocaleString()} estimated schema tokens/turn (threshold: ${tokenThreshold.toLocaleString()})`);
    }
    const sonnetMonthly = calculateModelCosts(fileEstimatedTokens)[0]?.monthlyTeamCostUsd ?? 0;
    findings.push(
      makeFinding({
        ruleId: 'MCP-FIN-009',
        severity: 'medium',
        file: filePath,
        relFile,
        line: 1,
        column: 1,
        message: `Context-window token bloat in ${relFile}: ${reasons.join(' and ')} (~$${sonnetMonthly.toFixed(2)}/mo per dev on Claude Sonnet 4.5).`,
        remediation: 'Set "disabled": true on rarely used servers or scope tools via "allowedTools" to cut per-turn LLM context tax.',
      })
    );
  }

  return {
    filePath,
    relFile,
    servers,
    findings,
    fixTargets,
    activeServerCount,
    disabledServerCount,
    estimatedTokens: fileEstimatedTokens,
    rawConfigTokens,
    parsedJson: root,
  };
}

/**
 * Applies --fix safely: rewrites hardcoded secrets to ${ENV_VAR} in place and appends
 * missing placeholder keys to .env.example (NEVER printing or writing real secrets!).
 */
function applyFixes(fileResults, rootDir) {
  const fixesApplied = [];
  const envVarsNeeded = new Set();

  for (const res of fileResults) {
    if (!res.parsedJson || !res.fixTargets || res.fixTargets.length === 0) continue;

    const rawContent = fs.readFileSync(res.filePath, 'utf8');
    const indent = detectJsonIndent(rawContent);
    const eol = detectEol(rawContent);
    const doc = structuredClone(res.parsedJson);
    let modified = false;

    for (const target of res.fixTargets) {
      const container = doc[target.containerKey];
      const srv = container?.[target.serverName];
      if (!srv || typeof srv !== 'object') continue;

      if (target.section === 'env' || target.section === 'headers') {
        if (srv[target.section] && typeof srv[target.section][target.key] === 'string') {
          srv[target.section][target.key] = target.replacement;
          modified = true;
          envVarsNeeded.add(target.envVar);
          fixesApplied.push({
            file: res.relFile,
            location: `${target.serverName}.${target.section}.${target.key}`,
            envVar: target.envVar,
            replacement: target.replacement,
          });
        }
      } else if (target.section === 'url') {
        if (typeof srv[target.key] === 'string') {
          srv[target.key] = target.replacement;
          modified = true;
          envVarsNeeded.add(target.envVar);
          fixesApplied.push({
            file: res.relFile,
            location: `${target.serverName}.${target.key}`,
            envVar: target.envVar,
            replacement: target.replacement,
          });
        }
      } else if (target.section === 'args') {
        if (Array.isArray(srv.args) && typeof srv.args[target.index] === 'string') {
          srv.args[target.index] = target.replacement;
          modified = true;
          envVarsNeeded.add(target.envVar);
          fixesApplied.push({
            file: res.relFile,
            location: `${target.serverName}.args[${target.index}]`,
            envVar: target.envVar,
            replacement: target.replacement,
          });
        }
      }
    }

    if (modified) {
      const serialized = JSON.stringify(doc, null, indent).replace(/\n/g, eol) + eol;
      fs.writeFileSync(res.filePath, serialized, 'utf8');
    }
  }

  let envExamplePath = null;
  const addedEnvExampleKeys = [];

  if (envVarsNeeded.size > 0) {
    envExamplePath = path.join(rootDir, '.env.example');
    let existingContent = '';
    const existingKeys = new Set();

    if (fs.existsSync(envExamplePath)) {
      existingContent = fs.readFileSync(envExamplePath, 'utf8');
      for (const rawLine of existingContent.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const cleaned = line.startsWith('export ') ? line.slice(7).trim() : line;
        const eqIdx = cleaned.indexOf('=');
        if (eqIdx > 0) {
          existingKeys.add(cleaned.slice(0, eqIdx).trim());
        }
      }
    }

    const sortedVars = [...envVarsNeeded].sort();
    const linesToAdd = [];
    for (const key of sortedVars) {
      if (!existingKeys.has(key)) {
        addedEnvExampleKeys.push(key);
        linesToAdd.push(`${key}=your_${key.toLowerCase()}_here`);
      }
    }

    if (linesToAdd.length > 0) {
      const eol = existingContent ? detectEol(existingContent) : '\n';
      const header = '# Added by Webin MCP Guard (--fix) — replace placeholders locally; never commit .env';
      const prefix = existingContent
        ? existingContent.endsWith('\n')
          ? eol
          : eol + eol
        : '';
      const block = `${prefix}${header}${eol}${linesToAdd.join(eol)}${eol}`;
      fs.writeFileSync(envExamplePath, existingContent + block, 'utf8');
    }
  }

  return {
    fixesApplied,
    envExamplePath: envExamplePath ? toPosix(path.relative(rootDir, envExamplePath)) : null,
    addedEnvExampleKeys,
  };
}

export function computeScoreAndGrade(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (f.severity in counts) counts[f.severity]++;
  }

  let deduction =
    counts.critical * 30 +
    counts.high * 15 +
    counts.medium * 7 +
    counts.low * 3;

  let score = Math.max(0, Math.min(100, 100 - deduction));

  // Any critical issue caps score in F band so leaked keys or RCE never look passing
  if (counts.critical > 0) {
    score = Math.min(score, 54);
  }

  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 70) grade = 'C';
  else if (score >= 55) grade = 'D';
  else grade = 'F';

  return { score, grade, counts };
}

export function shouldFailOn(findings, failOnLevel) {
  const normalized = String(failOnLevel || 'none').toLowerCase();
  const threshold = SEVERITY_RANK[normalized] ?? 0;
  if (threshold <= 0) return false;
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

/**
 * Main entry point: scans a repository or single MCP config file.
 * If options.fix is true, rewrites hardcoded secrets to ${ENV_VAR}, updates .env.example,
 * and re-scans so the returned report reflects post-fix hygiene + lists applied fixes.
 */
export function scanRepository(targetPath = '.', options = {}) {
  const startedAt = performance.now();
  const { rootDir, files } = discoverMcpConfigs(targetPath);

  let fileResults = files.map((f) =>
    auditSingleFile(f, fs.readFileSync(f, 'utf8'), { ...options, rootDir })
  );

  let fixSummary = {
    enabled: Boolean(options.fix),
    fixesApplied: [],
    envExamplePath: null,
    addedEnvExampleKeys: [],
  };

  if (options.fix) {
    const applied = applyFixes(fileResults, rootDir);
    fixSummary = {
      enabled: true,
      ...applied,
    };
    if (applied.fixesApplied.length > 0) {
      // Re-scan after applying fixes so scores/SARIF/exit codes reflect clean state
      fileResults = files.map((f) =>
        auditSingleFile(f, fs.readFileSync(f, 'utf8'), { ...options, rootDir })
      );
    }
  }

  // Cross-file duplicate server drift detection (extension v1.1.0 parity)
  const crossFileFindings = [];
  const serverOrigin = new Map();
  for (const res of fileResults) {
    for (const srv of res.servers) {
      const prev = serverOrigin.get(srv.name);
      if (prev && prev !== res.relFile) {
        crossFileFindings.push(
          makeFinding({
            ruleId: 'MCP-CFG-010',
            severity: 'low',
            file: res.filePath,
            relFile: res.relFile,
            server: srv.name,
            line: srv.line,
            column: 1,
            message: `MCP server "${srv.name}" is defined in both "${prev}" and "${res.relFile}". Multi-editor configs may drift.`,
            remediation: 'Consolidate shared MCP servers or keep editor-specific configs intentionally aligned.',
          })
        );
      } else {
        serverOrigin.set(srv.name, res.relFile);
      }
    }
  }

  const allFindings = [
    ...fileResults.flatMap((r) => r.findings),
    ...crossFileFindings,
  ].sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.relFile.localeCompare(b.relFile);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  // Aggregate tokens across discovered configs (max single-config footprint + unique total)
  const totalEstimatedTokens = fileResults.reduce((sum, r) => sum + r.estimatedTokens, 0);
  const totalServers = fileResults.reduce((sum, r) => sum + r.servers.length, 0);
  const activeServers = fileResults.reduce((sum, r) => sum + r.activeServerCount, 0);
  const disabledServers = fileResults.reduce((sum, r) => sum + r.disabledServerCount, 0);

  const { score, grade, counts } = computeScoreAndGrade(allFindings);
  const costEstimates = calculateModelCosts(totalEstimatedTokens, {
    turnsPerDay: options.turnsPerDay ?? 60,
    teamSize: options.teamSize ?? 1,
  });

  const durationMs = Math.round(performance.now() - startedAt);

  return {
    tool: {
      name: TOOL_NAME,
      package: 'webin-mcp-guard',
      version: TOOL_VERSION,
      publisher: PUBLISHER,
    },
    scannedAt: new Date().toISOString(),
    durationMs,
    rootDir,
    summary: {
      score,
      grade,
      filesScanned: fileResults.length,
      totalServers,
      activeServers,
      disabledServers,
      findingsCount: allFindings.length,
      counts,
      estimatedTokens: totalEstimatedTokens,
      monthlyEstSonnetUsd: Number((costEstimates[0]?.monthlyTeamCostUsd ?? 0).toFixed(2)),
    },
    fixes: fixSummary,
    files: fileResults.map((r) => ({
      file: r.relFile,
      activeServers: r.activeServerCount,
      disabledServers: r.disabledServerCount,
      estimatedTokens: r.estimatedTokens,
      rawConfigTokens: r.rawConfigTokens,
      servers: r.servers,
    })),
    findings: allFindings.map(({ fixMeta, ...pub }) => ({
      ...pub,
      suggestedEnvVar: fixMeta?.envVar || null,
    })),
    costEstimates,
  };
}
