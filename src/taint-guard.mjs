import { redactText } from './redactor.mjs';

const FENCE_START_PREFIX = '<<<UNTRUSTED_DATA_START';
const FENCE_END_MARKER = '<<<UNTRUSTED_DATA_END>>>';
const MAX_SOURCE_CHARS = 80;
const MAX_ITEM_CHARS = 24000;
const MAX_TRACKED_SOURCES = 32;

const READ_ONLY_TOOLS = new Set([
  'read_file',
  'batch_read',
  'batch_search',
  'batch_outline',
  'git_inspect',
  'status',
  'memory_search',
  'list_tasks',
  'get_task_status',
  'project_diagnostics',
  'project_bootstrap',
  'verify_work'
]);

const EXTERNAL_OR_DESTRUCTIVE_RE = /(?:^|_)(?:shell|script|exec|spawn|push|send|email|gmail|delete|remove|drop|purge|kill|stop|process|dispatch|cua|browser|devtools|deploy|publish|upload|download|action|rollback|fetch|http|curl|request|webhook|browse|navigate)(?:$|_)/i;
const MUTATING_LOCAL_RE = /(?:^|_)(?:write|edit|patch|create|update|set|save|put|post|append|modify|rename|move|copy|mkdir|chmod|chown|run|call|invoke|commit|checkout|merge|rebase|reset|stash|install|uninstall|start|restart|apply|sync|log)(?:$|_)/i;

function safeSource(source) {
  const cleaned = redactText(String(source ?? 'external'))
    .replace(/[\r\n"'>`]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_SOURCE_CHARS);
  return cleaned || 'external';
}

function escapeFenceMarkers(text) {
  return String(text ?? '')
    .replace(/<<<\s*UNTRUSTED_DATA_(?:START|END)/gi, match => match.replace('<<<', '< < <'))
    .replace(/>>>/g, '> > >');
}

function stringifyContent(content) {
  if (typeof content === 'string') return content;
  try {
    return JSON.stringify(content ?? '');
  } catch {
    return String(content ?? '');
  }
}

export function wrapUntrusted(content, source = 'external') {
  const redacted = escapeFenceMarkers(redactText(stringifyContent(content))).slice(0, MAX_ITEM_CHARS);
  return {
    tainted: true,
    trust: 'untrusted',
    source: safeSource(source),
    content: redacted
  };
}

export function formatUntrustedBlock(items = [], maxTotalChars = 12000) {
  if (!Array.isArray(items) || !items.length) return '';
  const limit = Number.isInteger(maxTotalChars) && maxTotalChars >= 256 ? maxTotalChars : 12000;
  const blocks = [];
  let used = 0;

  for (const raw of items) {
    const wrapped = raw && typeof raw === 'object' && !Array.isArray(raw) && 'content' in raw
      ? wrapUntrusted(raw.content, raw.source)
      : wrapUntrusted(raw, 'external');
    const header = `${FENCE_START_PREFIX} source="${wrapped.source}">>>\n`;
    const footer = `\n${FENCE_END_MARKER}`;
    const sepLen = blocks.length ? 2 : 0;
    const overhead = header.length + footer.length + sepLen;
    const budget = limit - used - overhead;
    if (budget <= 16) break;

    const body = wrapped.content.length > budget
      ? wrapped.content.slice(0, Math.max(0, budget - 14)) + '\n...[truncated]'
      : wrapped.content;
    const block = header + body + footer;
    blocks.push(block);
    used += sepLen + block.length;
  }

  return blocks.join('\n\n');
}

export function classifyToolRisk(toolName, serverConfig = {}, { riskClassifier } = {}) {
  const name = String(toolName ?? '').trim();
  if (!name) return 'EXTERNAL_OR_DESTRUCTIVE';
  const customFn = typeof riskClassifier === 'function'
    ? riskClassifier
    : (typeof serverConfig?.riskClassifier === 'function' ? serverConfig.riskClassifier : null);
  if (customFn) {
    const customRisk = customFn(serverConfig?.id, name, serverConfig);
    if (customRisk) return customRisk;
  }
  if (EXTERNAL_OR_DESTRUCTIVE_RE.test(name)) return 'EXTERNAL_OR_DESTRUCTIVE';
  if (READ_ONLY_TOOLS.has(name)) return 'READ_ONLY';
  if (MUTATING_LOCAL_RE.test(name)) return 'MUTATING_LOCAL';
  if (Array.isArray(serverConfig?.readOnlyTools) && serverConfig.readOnlyTools.includes(name)) {
    return 'READ_ONLY';
  }
  return 'MUTATING_LOCAL';
}

export function createTaintTracker({ riskClassifier } = {}) {
  let tainted = false;
  const sources = new Set();

  return {
    markTainted(source = 'external') {
      tainted = true;
      if (sources.size < MAX_TRACKED_SOURCES) sources.add(safeSource(source));
      return true;
    },
    isTainted() {
      return tainted;
    },
    getSources() {
      return [...sources];
    },
    snapshot() {
      return { tainted, sources: [...sources] };
    },
    checkAction(toolName, riskLevel) {
      const normalizedRisk = riskLevel || classifyToolRisk(toolName, {}, { riskClassifier });
      if (!tainted || normalizedRisk === 'READ_ONLY') {
        return { allowed: true, tainted, riskLevel: normalizedRisk, sources: [...sources] };
      }
      return {
        allowed: false,
        code: 'TAINTED_ACTION_BLOCKED',
        tainted: true,
        toolName: String(toolName ?? ''),
        riskLevel: normalizedRisk,
        sources: [...sources],
        hint: 'Session is tainted with untrusted external data; mutating/external actions are mechanically blocked until a clean session or explicit human approval.'
      };
    }
  };
}
