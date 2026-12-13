/**
 * Webin MCP Guard — Zero-dependency BPE Token Estimator & Multi-Model FinOps Cost Engine
 * Synced with Webin MCP Guard VS Code Extension v1.1.0 (Webin Studio).
 */

export const MODEL_PRICING_TABLE = Object.freeze([
  Object.freeze({
    id: 'claude-sonnet-4.5',
    label: 'Claude Sonnet 4.5',
    provider: 'Anthropic',
    inputPerMillionUsd: 3.0,
    cachedInputPerMillionUsd: 0.3,
    contextWindow: 200_000,
  }),
  Object.freeze({
    id: 'claude-opus-4.5',
    label: 'Claude Opus 4.5',
    provider: 'Anthropic',
    inputPerMillionUsd: 15.0,
    cachedInputPerMillionUsd: 1.5,
    contextWindow: 200_000,
  }),
  Object.freeze({
    id: 'gpt-5',
    label: 'GPT-5',
    provider: 'OpenAI',
    inputPerMillionUsd: 1.25,
    cachedInputPerMillionUsd: 0.125,
    contextWindow: 400_000,
  }),
  Object.freeze({
    id: 'gpt-4.1',
    label: 'GPT-4.1',
    provider: 'OpenAI',
    inputPerMillionUsd: 2.0,
    cachedInputPerMillionUsd: 0.5,
    contextWindow: 1_000_000,
  }),
  Object.freeze({
    id: 'gemini-2.5-pro',
    label: 'Gemini 2.5 Pro',
    provider: 'Google',
    inputPerMillionUsd: 1.25,
    cachedInputPerMillionUsd: 0.3125,
    contextWindow: 1_000_000,
  }),
  Object.freeze({
    id: 'gemini-2.5-flash',
    label: 'Gemini 2.5 Flash',
    provider: 'Google',
    inputPerMillionUsd: 0.15,
    cachedInputPerMillionUsd: 0.0375,
    contextWindow: 1_000_000,
  }),
]);

/**
 * Empirically calibrated per-server runtime MCP tool-schema token footprints
 * (average tokens injected into every LLM system turn via tools/list).
 */
const KNOWN_SERVER_TOOL_OVERHEAD = [
  { match: /\b(github|gh)\b/i, tokens: 4200, avgTools: 26, category: 'GitHub' },
  { match: /\b(playwright|browserbase|puppeteer|chrome-devtools|selenium)\b/i, tokens: 3800, avgTools: 22, category: 'Browser Automation' },
  { match: /\b(jira|atlassian|confluence)\b/i, tokens: 3600, avgTools: 24, category: 'Atlassian / Jira' },
  { match: /\b(notion|linear|asana|clickup|monday)\b/i, tokens: 3100, avgTools: 18, category: 'Project Management' },
  { match: /\b(slack|discord|teams)\b/i, tokens: 2800, avgTools: 16, category: 'Messaging' },
  { match: /\b(supabase|firebase|cloudflare|aws|gcp|azure|vercel|netlify)\b/i, tokens: 3400, avgTools: 20, category: 'Cloud / Infra' },
  { match: /\b(stripe|shopify|hubspot|salesforce|zendesk)\b/i, tokens: 3200, avgTools: 19, category: 'SaaS / CRM' },
  { match: /\b(postgres|postgresql|mysql|mariadb|mssql|mongo|mongodb|redis|sqlite|bigquery|snowflake)\b/i, tokens: 2400, avgTools: 12, category: 'Database' },
  { match: /\b(filesystem|fs|desktop-commander|shell|terminal|bash|docker|kubernetes|k8s)\b/i, tokens: 2100, avgTools: 11, category: 'Local System / Ops' },
  { match: /\b(figma|canva|sentry|datadog|grafana|gitlab)\b/i, tokens: 2900, avgTools: 16, category: 'DevTools / Design' },
  { match: /\b(brave|tavily|exa|firecrawl|fetch|perplexity|search)\b/i, tokens: 1400, avgTools: 6, category: 'Web Search / Fetch' },
  { match: /\b(memory|sequential-thinking|context7|time|everything)\b/i, tokens: 1200, avgTools: 5, category: 'Utility / Memory' },
];

export const DEFAULT_SERVER_TOOL_OVERHEAD = 1600;

/**
 * JSON/Code-aware deterministic token estimator calibrated for BPE tokenizers
 * (o200k_base / cl100k_base / Claude / Gemini SentencePiece) with zero native dependencies.
 */
export function estimateTokens(text) {
  if (!text || typeof text !== 'string' || text.length === 0) {
    return 0;
  }

  let tokens = 0;
  const segments = text.match(
    /[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]|[A-Za-z]+|\d+|[{}[\]():,"'`]+|[^\sA-Za-z0-9\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af{}[\]():,"'`]+|\s+/g
  );

  if (!segments) {
    return Math.ceil(text.length / 4);
  }

  for (const seg of segments) {
    if (/^\s+$/.test(seg)) {
      const newlines = (seg.match(/\n/g) || []).length;
      if (newlines > 0) {
        tokens += newlines;
      } else if (seg.length >= 4) {
        tokens += Math.ceil(seg.length / 4);
      }
      continue;
    }

    if (/^[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]$/.test(seg)) {
      tokens += 1.5;
      continue;
    }

    if (/^[A-Za-z]+$/.test(seg)) {
      const subParts = seg.split(/(?=[A-Z])/).filter(Boolean);
      for (const part of subParts) {
        tokens += part.length <= 7 ? 1 : Math.ceil(part.length / 4.2);
      }
      continue;
    }

    if (/^\d+$/.test(seg)) {
      tokens += Math.ceil(seg.length / 3);
      continue;
    }

    if (/^[{}[\]():,"'`]+$/.test(seg)) {
      tokens += Math.ceil(seg.length / 2);
      continue;
    }

    tokens += Math.ceil(seg.length / 3.5);
  }

  return Math.max(1, Math.round(tokens));
}

export function estimateJsonTokens(value) {
  try {
    return estimateTokens(JSON.stringify(value));
  } catch {
    return 0;
  }
}

/**
 * Estimates per-turn LLM context token overhead for a single MCP server entry.
 * Disabled servers contribute 0 tokens at runtime.
 */
export function estimateServerSchemaTokens(serverName, serverConfig) {
  if (!serverConfig || typeof serverConfig !== 'object') {
    return { configTokens: 0, runtimeTokens: 0, estimatedTools: 0, matchedProfile: null };
  }

  const isDisabled =
    serverConfig.disabled === true ||
    serverConfig.enabled === false;

  const configTokens = estimateJsonTokens(serverConfig);

  if (isDisabled) {
    return {
      configTokens,
      runtimeTokens: 0,
      estimatedTools: 0,
      matchedProfile: 'Disabled (0 runtime tokens)',
    };
  }

  // If explicit inline tools array is provided, measure actual schema tokens directly
  if (Array.isArray(serverConfig.tools) && serverConfig.tools.length > 0) {
    const toolTokens = estimateJsonTokens(serverConfig.tools);
    return {
      configTokens,
      runtimeTokens: Math.max(configTokens, toolTokens),
      estimatedTools: serverConfig.tools.length,
      matchedProfile: 'Inline tool schema',
    };
  }

  // Match against empirically calibrated MCP server profiles
  const fingerprint = [
    serverName || '',
    typeof serverConfig.command === 'string' ? serverConfig.command : '',
    Array.isArray(serverConfig.args) ? serverConfig.args.join(' ') : '',
    typeof serverConfig.url === 'string' ? serverConfig.url : '',
  ].join(' ');

  let baseOverhead = DEFAULT_SERVER_TOOL_OVERHEAD;
  let estimatedTools = 8;
  let matchedProfile = 'Standard MCP Server';

  for (const profile of KNOWN_SERVER_TOOL_OVERHEAD) {
    if (profile.match.test(fingerprint)) {
      baseOverhead = profile.tokens;
      estimatedTools = profile.avgTools;
      matchedProfile = profile.category;
      break;
    }
  }

  // If explicit allowedTools / includeTools allowlist is set, scale overhead proportionally
  const allowlist = Array.isArray(serverConfig.allowedTools)
    ? serverConfig.allowedTools
    : Array.isArray(serverConfig.includeTools)
      ? serverConfig.includeTools
      : null;

  if (allowlist && allowlist.length > 0 && !allowlist.includes('*')) {
    const ratio = Math.min(1, Math.max(0.15, allowlist.length / Math.max(estimatedTools, 1)));
    baseOverhead = Math.round(baseOverhead * ratio);
    estimatedTools = allowlist.length;
  }

  return {
    configTokens,
    runtimeTokens: configTokens + baseOverhead,
    estimatedTools,
    matchedProfile,
  };
}

/**
 * Calculates multi-model FinOps cost projections matching Webin MCP Guard v1.1.0.
 */
export function calculateModelCosts(tokens, options = {}) {
  const turnsPerDay = Math.max(1, Number(options.turnsPerDay ?? 60));
  const workdaysPerMonth = Math.max(1, Number(options.workdaysPerMonth ?? 22));
  const teamSize = Math.max(1, Number(options.teamSize ?? 1));
  const monthlyTurns = turnsPerDay * workdaysPerMonth * teamSize;

  return MODEL_PRICING_TABLE.map((model) => {
    const costPerTurnUsd = (tokens / 1_000_000) * model.inputPerMillionUsd;
    const costPer1kTurnsUsd = costPerTurnUsd * 1_000;
    const cachedCostPer1kTurnsUsd = (tokens / 1_000_000) * model.cachedInputPerMillionUsd * 1_000;
    const monthlyTeamCostUsd = costPerTurnUsd * monthlyTurns;
    const contextPercent = Number(((tokens / model.contextWindow) * 100).toFixed(3));

    return {
      modelId: model.id,
      label: model.label,
      provider: model.provider,
      tokens,
      costPerTurnUsd,
      costPer1kTurnsUsd,
      cachedCostPer1kTurnsUsd,
      monthlyTeamCostUsd,
      contextPercent,
    };
  });
}

export function formatUsd(amount) {
  if (!Number.isFinite(amount) || amount === 0) {
    return '$0.00';
  }
  if (amount < 0.001) {
    return `$${amount.toFixed(5)}`;
  }
  if (amount < 0.01) {
    return `$${amount.toFixed(4)}`;
  }
  if (amount < 1) {
    return `$${amount.toFixed(3)}`;
  }
  return `$${amount.toFixed(2)}`;
}
