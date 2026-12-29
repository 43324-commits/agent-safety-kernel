const DEFAULT_MASK = '[redacted]';

const SENSITIVE_KEY_RE = /^(?:x[-_]?api[-_]?key|api[-_]?key|proxy[-_]?authorization|authorization|(?:set[-_])?cookie|password|passwd|pwd|client[-_]?secret|refresh[-_]?token|access[-_]?token|bearer[-_]?token|experimental[-_]?bearer[-_]?token|id[-_]?token|auth[-_]?token|access[-_]?key|private[-_]?key|secret[-_]?path|secret|token)$|(?:^|[_-])(?:api[_-]?key|x[_-]?api[_-]?key|access[_-]?key|secret|client[_-]?secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|bearer[_-]?token|id[_-]?token|auth[_-]?token|authorization|cookie|set[_-]?cookie|private[_-]?key)(?:$|[_-])|(?:^|[_-])token$/i;
const fieldCore = /(?:x[-_]?api[-_]?key|api[-_]?key|client[-_]?secret|refresh[-_]?token|access[-_]?token|bearer[-_]?token|experimental[-_]?bearer[-_]?token|secret[-_]?path|auth[-_]?token|private[-_]?key|password|passwd|secret|token)/;
const fields = new RegExp(`(?:[a-z0-9]+[-_])?${fieldCore.source}`);
const pem = /-----BEGIN ([A-Z0-9 -]*?PRIVATE KEY)-----[\s\S]*?(?:-----END \1-----|$)/;
const q = /(?:\\?["'])?/.source;
// Quoted values (including escaped JSON quotes) may end at the current log boundary before closing.
// Backslash branches are mutually exclusive by run length (4, 3, 2, 1) to guarantee O(n) matching.
const quotedValue = [
  /\\"(?:\\\\\\\\|\\\\\\[^\\]|\\\\[^\\]|\\[^\\"]|[^\\])*(?:\\"|\\{0,3}$)/,
  /\\'(?:\\\\\\\\|\\\\\\[^\\]|\\\\[^\\]|\\[^\\']|[^\\])*(?:\\'|\\{0,3}$)/,
  /"(?:\\[\s\S]|[^"\\])*(?:"|\\?$)/,
  /'(?:\\[\s\S]|[^'\\])*(?:'|\\?$)/
].map(r => r.source).join('|');
const header = new RegExp(`\\b(?:set[-_])?cookie${q}\\s*[:=]\\s*(?:${quotedValue}|[^\\r\\n]*)`);
const auth = new RegExp(`\\b(?:proxy[-_])?authorization${q}\\s*[:=]\\s*(?:${quotedValue}|[^\\r\\n]+)|\\bbearer[ \\t]+[a-z0-9._~+/=-]+`);
const uri = /\b[a-z][a-z0-9+.\-]{0,63}:\/\/(?:[^\s/@"':]*:[^\s/"']*@|[^\s/@"']+@)/;
const tokens = /eyJ[\w-]+\.[\w-]+\.[\w-]*|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[a-z]-[\w-]+|(?:hf_|mfa_|(?<![a-z0-9])(?:sk-|sk_(?:live|test)_|rk_(?:live|test)_|npm_)|glpat-|xx[gk]_|1\/\/|ya29\.|AIza|gh[pousr]_|github_pat_)[a-z0-9_.-]{8,}/;
const value = new RegExp(`(?:${quotedValue}|(?:(?:bearer|basic|token)[ \\t]+)?[^\\s"',;&}]+)`);
const prefix = `\\b${fields.source}${q}\\s*[:=]\\s*`;
const secretPattern = new RegExp([
  `(?:${prefix})?${pem.source}`,
  header.source,
  auth.source,
  uri.source,
  tokens.source,
  prefix + value.source
].join('|'), 'gi');

function applyCustomRule(text, customRule, mask) {
  if (typeof customRule !== 'function') return text;
  try {
    const result = customRule(text);
    const output = typeof result === 'string' ? result : result?.text;
    return typeof output === 'string' ? output : mask;
  } catch {
    return mask;
  }
}

export function isSensitiveKey(key) {
  if (typeof key !== 'string') return false;
  const trimmed = key.trim();
  if (!trimmed) return false;
  const normalized = trimmed.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  return SENSITIVE_KEY_RE.test(trimmed) || SENSITIVE_KEY_RE.test(normalized);
}

export function maskSecret(key) {
  if (!key) return '';
  const prefixText = key.startsWith('sk-') ? 'sk-***' : '***';
  return key.length >= 8 ? prefixText + key.slice(-4) : prefixText;
}

export function createRedactor({ mask = DEFAULT_MASK, customRule = null } = {}) {
  const safeMask = typeof mask === 'string' && mask ? mask : DEFAULT_MASK;

  function redactSecretsInText(text = '', start = 0, rule = customRule) {
    const input = String(text ?? '');
    const offset = start > 0 ? start : 0;
    let cursor = offset;
    let result = '';
    for (const match of input.matchAll(secretPattern)) {
      const end = match.index + match[0].length;
      if (end <= cursor) continue;
      if (cursor < match.index) result += input.slice(cursor, match.index);
      result += safeMask;
      cursor = end;
    }
    result = applyCustomRule(result + input.slice(cursor), rule, safeMask);
    // Custom rules expose no span information; fail closed if slicing splits a match.
    if (offset && typeof rule === 'function' && !redactSecretsInText(input, 0, rule).endsWith(result)) {
      return safeMask;
    }
    return result;
  }

  function redactText(val) {
    const text = String(val ?? '')
      .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, '[PRIVATE KEY]')
      .replace(/(\b(?:set[-_])?cookie["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*')/gi, (_, pfx, v) => {
        const quote = v[0];
        return `${pfx}${quote}${safeMask}${quote}`;
      })
      .replace(/(\b(?:set[-_])?cookie\s*:\s*)(?!["']?\[redacted\])[^\r\n]*/gi, `$1${safeMask}`)
      .replace(/(\b(?:proxy[-_])?authorization["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;}&]+)/gi, (_, pfx, v) => {
        const quote = (v[0] === '"' || v[0] === "'") ? v[0] : '';
        return quote ? `${pfx}${quote}${safeMask}${quote}` : `${pfx}${safeMask}`;
      })
      .replace(/(\bbearer\s+["']?)[^\s"',;]+/gi, `$1${safeMask}`)
      .replace(/(\b\w[\w+.-]*:\/\/)[^\s/?#@]+@/g, '$1***@')
      .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, safeMask)
      .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, safeMask)
      .replace(/\bxox[baprs]-[A-Za-z0-9-]+/g, safeMask)
      .replace(/\bhf_[A-Za-z0-9]{10,}/g, safeMask)
      .replace(/\bsk-[\w.-]+/gi, safeMask)
      .replace(/\bxx[gk]_[\w.-]+/gi, safeMask)
      .replace(/\b1\/\/[A-Za-z0-9_.-]+/g, safeMask)
      .replace(/\bya29\.[A-Za-z0-9_.-]+/g, safeMask)
      .replace(/\bAIza[0-9A-Za-z_-]{10,}/g, safeMask)
      .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)/g, safeMask)
      .replace(/(\b(?:x[-_]?api[-_]?key|api[-_]?key|client[-_]?secret|refresh[-_]?token|access[-_]?token|bearer[-_]?token|secret[-_]?path|auth[-_]?token|private[-_]?key|password|passwd|secret|token)["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;}&]+)/gi, (_, pfx, v) => {
        const quote = (v[0] === '"' || v[0] === "'") ? v[0] : '';
        return quote ? `${pfx}${quote}${safeMask}${quote}` : `${pfx}${safeMask}`;
      });
    return applyCustomRule(text, customRule, safeMask);
  }

  function redactKeyValue(key, value) {
    if (isSensitiveKey(key) && (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')) {
      return safeMask;
    }
    return typeof value === 'string' ? redactText(value) : value;
  }

  function redactObject(value, { maxDepth = 8 } = {}, depth = 0, seen = new WeakSet()) {
    if (value === null || value === undefined) return value;
    if (typeof value === 'string') return redactText(value);
    if (typeof value !== 'object') return value;
    if (depth >= maxDepth || seen.has(value)) return safeMask;
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map(item => redactObject(item, { maxDepth }, depth + 1, seen));
      }
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        if (isSensitiveKey(k) && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')) {
          out[k] = safeMask;
        } else {
          out[k] = redactObject(v, { maxDepth }, depth + 1, seen);
        }
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }

  return { redactText, redactSecretsInText, redactKeyValue, redactObject, isSensitiveKey, maskSecret };
}

const defaultRedactor = createRedactor();
export const redactText = defaultRedactor.redactText;
export const redactSecretsInText = defaultRedactor.redactSecretsInText;
export const redactKeyValue = defaultRedactor.redactKeyValue;
export const redactObject = defaultRedactor.redactObject;
