import { randomUUID } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, statSync, unlinkSync, writeSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { check, writeJson } from './internal/fs-utils.mjs';
import { isSensitiveKey, redactKeyValue, redactText } from './redactor.mjs';

const TASK_ID_RE = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$/;
const UUID_RE = /^[a-f0-9-]{36}$/i;
const MAX_ANNOTATIONS = 50;
const MAX_DIFF_STAT_CHARS = 8000;
const MAX_FILES = 200;
const MAX_COMMENT_CHARS = 2000;
const MAX_REASON_CHARS = 1000;
const MAX_NOTE_CHARS = 1000;
const MAX_GATES = 100;
const MAX_CONTEXT_CHARS = 4000;
const MAX_CONTEXT_KEYS = 40;
const LOCK_SYNC_TIMEOUT_MS = 250;
const LOCK_ASYNC_TIMEOUT_MS = 2000;
const LOCK_STALE_MS = 10_000;
const RECLAIM_LOCK_STALE_MS = 2_000;
const RECLAIM_RELEASE_MAX_ATTEMPTS = 5;
const RECLAIM_RELEASE_RETRY_MS = 5;

const SEVERITY_LEVELS = new Set(['info', 'nit', 'warn', 'warning', 'error', 'blocker', 'critical']);
const RISK_LEVELS = new Set(['low', 'medium', 'high', 'critical']);
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepMs(ms) {
  if (ms > 0) Atomics.wait(SLEEP_BUF, 0, 0, ms);
}

function delayAsync(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function sanitizeSingleLine(value) {
  return String(value ?? '')
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .trim();
}

function validateTaskId(taskId) {
  check(typeof taskId === 'string' && TASK_ID_RE.test(taskId), 'Invalid taskId', 400);
  return taskId;
}

function sanitizeContext(value, depth = 0, seen = new WeakSet()) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return redactText(value).slice(0, MAX_CONTEXT_CHARS);
  if (depth >= 4 || typeof value !== 'object' || seen.has(value)) return null;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.slice(0, 40).map(item => sanitizeContext(item, depth + 1, seen));
    }
    const out = {};
    let keyCount = 0;
    for (const [k, v] of Object.entries(value)) {
      if (keyCount >= MAX_CONTEXT_KEYS) break;
      if (UNSAFE_KEYS.has(k) || v === undefined) continue;
      const safeKey = redactText(k).slice(0, 80);
      if (!safeKey || UNSAFE_KEYS.has(safeKey)) continue;
      out[safeKey] = isSensitiveKey(k)
        ? (v === null ? null : (typeof v === 'object' ? '[redacted]' : redactKeyValue(k, v)))
        : sanitizeContext(v, depth + 1, seen);
      keyCount++;
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export function createReviewBundle({ taskId, diffStat = '', files = [] } = {}) {
  const id = validateTaskId(taskId);
  check(typeof diffStat === 'string', 'Invalid diffStat', 400);
  check(Array.isArray(files) && files.length <= MAX_FILES, 'Invalid files list', 400);
  const cleanFiles = files.map(f => {
    check(typeof f === 'string' && f.trim() && !/[\0\r\n]/.test(f), 'Invalid file path', 400);
    return redactText(f.trim()).slice(0, 300);
  });
  return {
    id: randomUUID(),
    taskId: id,
    status: 'open',
    diffStat: redactText(diffStat).slice(0, MAX_DIFF_STAT_CHARS),
    files: cleanFiles,
    annotations: [],
    createdAt: Date.now()
  };
}

export function addAnnotation(bundle, { file, line = null, severity = 'warn', comment } = {}) {
  check(bundle && typeof bundle === 'object' && Array.isArray(bundle.annotations), 'Invalid review bundle', 400);
  check(bundle.status === 'open', 'Review bundle is already finalized', 409);
  check(bundle.annotations.length < MAX_ANNOTATIONS, `Annotations limit reached (${MAX_ANNOTATIONS})`, 400);
  check(typeof file === 'string' && file.trim() && file.length <= 300 && !/[\0\r\n]/.test(file), 'Invalid annotation file', 400);
  if (line !== null && line !== undefined) {
    check(Number.isInteger(line) && line >= 1 && line <= 1_000_000, 'Invalid annotation line', 400);
  }
  const normSeverity = String(severity ?? 'warn').trim().toLowerCase();
  check(SEVERITY_LEVELS.has(normSeverity), 'Invalid annotation severity', 400);
  check(typeof comment === 'string' && comment.trim() && comment.length <= MAX_COMMENT_CHARS, 'Invalid annotation comment', 400);

  const entry = {
    id: randomUUID(),
    file: redactText(file.trim()).slice(0, 300),
    line: line ?? null,
    severity: normSeverity,
    comment: redactText(comment.trim()).slice(0, MAX_COMMENT_CHARS),
    createdAt: Date.now()
  };
  bundle.annotations.push(entry);
  return { ...entry };
}

export function finalizeBounceBack(bundle) {
  check(bundle && typeof bundle === 'object' && Array.isArray(bundle.annotations), 'Invalid review bundle', 400);
  check(bundle.status === 'open', 'Review bundle is already finalized', 409);
  const finalizedAt = Date.now();
  bundle.status = 'bounced_back';
  bundle.finalizedAt = finalizedAt;

  const annotations = bundle.annotations.map(a => ({
    id: sanitizeSingleLine(a.id ?? ''),
    file: sanitizeSingleLine(redactText(String(a.file ?? ''))).slice(0, 300),
    line: Number.isInteger(a.line) ? a.line : null,
    severity: SEVERITY_LEVELS.has(String(a.severity ?? '').toLowerCase()) ? String(a.severity).toLowerCase() : 'warn',
    comment: redactText(String(a.comment ?? '')).slice(0, MAX_COMMENT_CHARS),
    createdAt: a.createdAt ?? finalizedAt
  }));
  const blockerCount = annotations.filter(a => ['blocker', 'critical', 'error'].includes(a.severity)).length;
  const diffStat = redactText(String(bundle.diffStat ?? '')).slice(0, MAX_DIFF_STAT_CHARS);
  const files = Array.isArray(bundle.files)
    ? bundle.files.map(f => sanitizeSingleLine(redactText(String(f))).slice(0, 300))
    : [];

  const safeTaskId = sanitizeSingleLine(redactText(bundle.taskId));
  const safeBundleId = sanitizeSingleLine(bundle.id);
  const lines = [
    `[REVIEW BOUNCE-BACK] task=${safeTaskId} bundle=${safeBundleId}`,
    `annotations=${annotations.length} blockers=${blockerCount}`
  ];
  if (files.length) lines.push(`files=${files.join(', ')}`);
  if (diffStat) lines.push(`diffStat: ${sanitizeSingleLine(diffStat.replace(/\r?\n/g, ' | '))}`);
  lines.push('请逐条修复以下批注后重新提交审查：');
  annotations.forEach((a, idx) => {
    const safeFile = sanitizeSingleLine(a.file);
    const loc = a.line ? `${safeFile}:${a.line}` : safeFile;
    const safeComment = sanitizeSingleLine(a.comment);
    lines.push(`${idx + 1}. [${a.severity.toUpperCase()}] ${loc} — ${safeComment}`);
  });
  const instruction = redactText(lines.join('\n'));

  return {
    id: bundle.id,
    taskId: bundle.taskId,
    status: 'bounced_back',
    annotationCount: annotations.length,
    blockerCount,
    diffStat,
    files,
    annotations,
    instruction,
    finalizedAt
  };
}

function sanitizeStoredGate(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (typeof raw.id !== 'string' || !UUID_RE.test(raw.id)) return null;
  if (raw.status !== 'blocked' && raw.status !== 'resolved') return null;
  if (typeof raw.reason !== 'string' || !raw.reason.trim()) return null;
  if (!RISK_LEVELS.has(raw.riskLevel)) return null;
  if (!Array.isArray(raw.options) || raw.options.length === 0 || raw.options.length > 10) return null;
  const options = [];
  const seenOpt = new Set();
  for (const opt of raw.options) {
    if (typeof opt !== 'string' || !opt.trim() || opt.length > 64 || /[\0\r\n]/.test(opt)) return null;
    const clean = redactText(opt.trim());
    if (!seenOpt.has(clean)) {
      seenOpt.add(clean);
      options.push(clean);
    }
  }
  if (!options.length) return null;
  let decision = null;
  if (raw.status === 'resolved') {
    if (typeof raw.decision !== 'string' || !raw.decision.trim()) return null;
    const cleanDecision = redactText(raw.decision.trim()).slice(0, 64);
    if (!options.includes(cleanDecision)) return null;
    decision = cleanDecision;
  } else if (typeof raw.decision === 'string') {
    decision = redactText(raw.decision).slice(0, 64);
  }
  return {
    id: raw.id,
    taskId: typeof raw.taskId === 'string' && raw.taskId.trim() ? redactText(raw.taskId).slice(0, 64) : 'unknown',
    reason: redactText(raw.reason).slice(0, MAX_REASON_CHARS),
    riskLevel: raw.riskLevel,
    options,
    context: sanitizeContext(raw.context),
    status: raw.status,
    createdAt: typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : 0,
    resolvedAt: typeof raw.resolvedAt === 'number' && Number.isFinite(raw.resolvedAt) ? raw.resolvedAt : null,
    decision,
    note: redactText(String(raw.note ?? '')).slice(0, MAX_NOTE_CHARS)
  };
}

function trimNonBlocked(list) {
  const result = [...list];
  while (result.length > MAX_GATES) {
    const resolvedIdx = result.findLastIndex(g => g.status !== 'blocked');
    if (resolvedIdx >= 0) result.splice(resolvedIdx, 1);
    else break;
  }
  return result;
}

function cloneGate(gate) {
  return structuredClone(gate);
}

function corruptedError(message) {
  const err = new Error(message);
  err.status = 500;
  err.code = 'GATE_STORE_CORRUPTED';
  return err;
}

function normalizeLimit(limit) {
  if (limit === undefined || limit === null || (typeof limit === 'string' && limit.trim() === '')) {
    return 50;
  }
  const parsed = Number(limit);
  return Number.isFinite(parsed) ? Math.min(Math.max(1, Math.trunc(parsed)), MAX_GATES) : 50;
}

export function createDecisionGate(dataDir, {
  syncLockTimeoutMs = LOCK_SYNC_TIMEOUT_MS,
  asyncLockTimeoutMs = LOCK_ASYNC_TIMEOUT_MS,
  lockStaleMs = LOCK_STALE_MS
} = {}) {
  check(typeof dataDir === 'string' && dataDir.trim(), 'Invalid dataDir', 400);
  const file = join(dataDir, 'decision-gates.json');
  const lockFile = `${file}.lock`;
  const reclaimLockFile = `${file}.lock.reclaim`;
  const effectiveSyncTimeoutMs = Number.isInteger(syncLockTimeoutMs) && syncLockTimeoutMs >= 1
    ? Math.min(syncLockTimeoutMs, 500)
    : LOCK_SYNC_TIMEOUT_MS;
  const effectiveAsyncTimeoutMs = Number.isInteger(asyncLockTimeoutMs) && asyncLockTimeoutMs >= 1
    ? Math.min(asyncLockTimeoutMs, 10_000)
    : LOCK_ASYNC_TIMEOUT_MS;
  const effectiveStaleMs = Number.isInteger(lockStaleMs) && lockStaleMs >= 100
    ? lockStaleMs
    : LOCK_STALE_MS;
  let gates = [];
  let corrupted = false;

  function tryCreateLockFile(path, payload) {
    let fd = null;
    try {
      fd = openSync(path, 'wx');
      writeSync(fd, payload);
      return true;
    } catch (err) {
      if (err?.code === 'EEXIST') return false;
      if (process.platform === 'win32' && (err?.code === 'EPERM' || err?.code === 'EACCES' || err?.code === 'EBUSY')) {
        return false;
      }
      throw err;
    } finally {
      if (fd !== null) {
        try { closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  function releaseOwnLock(path, expectedToken) {
    try {
      if (readFileSync(path, 'utf8') === expectedToken) {
        unlinkSync(path);
      }
    } catch { /* ignore if already released or reclaimed */ }
  }

  function releaseMainLock(expectedToken, acquiredAt) {
    const nearStale = Date.now() - acquiredAt >= Math.floor(effectiveStaleMs / 2);
    if (!nearStale) {
      releaseOwnLock(lockFile, expectedToken);
      return;
    }
    const reclaimToken = `${process.pid}:${randomUUID()}`;
    let gotReclaim = false;
    for (let attempt = 0; attempt < RECLAIM_RELEASE_MAX_ATTEMPTS; attempt++) {
      if (tryCreateLockFile(reclaimLockFile, reclaimToken)) {
        gotReclaim = true;
        break;
      }
      if (attempt + 1 < RECLAIM_RELEASE_MAX_ATTEMPTS) {
        sleepMs(RECLAIM_RELEASE_RETRY_MS * (attempt + 1));
      }
    }
    if (!gotReclaim) {
      // Conservative exit: never unlink main lock without holding reclaim lock
      // to avoid overlapping with an active reclaimer and deleting a newly acquired lock.
      return;
    }
    try {
      releaseOwnLock(lockFile, expectedToken);
    } finally {
      releaseOwnLock(reclaimLockFile, reclaimToken);
    }
  }

  async function releaseMainLockAsync(expectedToken, acquiredAt) {
    const nearStale = Date.now() - acquiredAt >= Math.floor(effectiveStaleMs / 2);
    if (!nearStale) {
      releaseOwnLock(lockFile, expectedToken);
      return;
    }
    const reclaimToken = `${process.pid}:${randomUUID()}`;
    let gotReclaim = false;
    for (let attempt = 0; attempt < RECLAIM_RELEASE_MAX_ATTEMPTS; attempt++) {
      if (tryCreateLockFile(reclaimLockFile, reclaimToken)) {
        gotReclaim = true;
        break;
      }
      if (attempt + 1 < RECLAIM_RELEASE_MAX_ATTEMPTS) {
        await delayAsync(RECLAIM_RELEASE_RETRY_MS * (attempt + 1));
      }
    }
    if (!gotReclaim) {
      return;
    }
    try {
      releaseOwnLock(lockFile, expectedToken);
    } finally {
      releaseOwnLock(reclaimLockFile, reclaimToken);
    }
  }

  function tryReclaimStaleLock() {
    let st;
    try {
      st = statSync(lockFile);
    } catch {
      return false;
    }
    if (Date.now() - st.mtimeMs <= effectiveStaleMs) return false;

    const reclaimToken = `${process.pid}:${randomUUID()}`;
    if (!tryCreateLockFile(reclaimLockFile, reclaimToken)) {
      try {
        const rst = statSync(reclaimLockFile);
        if (Date.now() - rst.mtimeMs > RECLAIM_LOCK_STALE_MS) {
          const oldReclaim = readFileSync(reclaimLockFile, 'utf8');
          const rst2 = statSync(reclaimLockFile);
          if (Date.now() - rst2.mtimeMs > RECLAIM_LOCK_STALE_MS && readFileSync(reclaimLockFile, 'utf8') === oldReclaim) {
            unlinkSync(reclaimLockFile);
          }
        }
      } catch { /* ignore */ }
      return false;
    }

    try {
      let st2;
      try {
        st2 = statSync(lockFile);
      } catch {
        return false;
      }
      if (Date.now() - st2.mtimeMs <= effectiveStaleMs) {
        return false;
      }
      let staleToken = '';
      try {
        staleToken = readFileSync(lockFile, 'utf8');
      } catch { /* ignore */ }
      try {
        if (readFileSync(lockFile, 'utf8') === staleToken) {
          unlinkSync(lockFile);
          return true;
        }
      } catch { /* ignore */ }
      return false;
    } finally {
      releaseOwnLock(reclaimLockFile, reclaimToken);
    }
  }

  function withLock(fn) {
    mkdirSync(dirname(file), { recursive: true });
    const deadline = Date.now() + effectiveSyncTimeoutMs;
    const token = `${process.pid}:${randomUUID()}`;
    let acquiredAt = 0;
    let attempt = 0;
    while (true) {
      if (tryCreateLockFile(lockFile, token)) {
        acquiredAt = Date.now();
        break;
      }
      if (tryReclaimStaleLock()) continue;
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw Object.assign(new Error('Decision gate lock timeout'), { status: 503, code: 'GATE_LOCK_TIMEOUT' });
      }
      const slice = Math.min(4 + attempt * 2, 12, remaining);
      attempt++;
      sleepMs(slice);
    }
    try {
      return fn();
    } finally {
      releaseMainLock(token, acquiredAt);
    }
  }

  async function withLockAsync(fn) {
    mkdirSync(dirname(file), { recursive: true });
    const deadline = Date.now() + effectiveAsyncTimeoutMs;
    const token = `${process.pid}:${randomUUID()}`;
    let acquiredAt = 0;
    let attempt = 0;
    while (true) {
      if (tryCreateLockFile(lockFile, token)) {
        acquiredAt = Date.now();
        break;
      }
      if (tryReclaimStaleLock()) continue;
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw Object.assign(new Error('Decision gate lock timeout'), { status: 503, code: 'GATE_LOCK_TIMEOUT' });
      }
      const slice = Math.min(5 + attempt * 3, 25, remaining);
      attempt++;
      await delayAsync(slice);
    }
    try {
      return await fn();
    } finally {
      await releaseMainLockAsync(token, acquiredAt);
    }
  }

  function loadFromDisk({ strict = false } = {}) {
    if (!existsSync(file)) {
      gates = [];
      corrupted = false;
      return;
    }
    try {
      const rawText = readFileSync(file, 'utf8');
      const parsed = JSON.parse(rawText);
      if (!Array.isArray(parsed)) {
        throw new Error('decision-gates.json root is not an array');
      }
      // Fail-closed on any malformed entry instead of silently dropping it and overwriting disk state.
      const sanitized = [];
      for (let i = 0; i < parsed.length; i++) {
        const entry = sanitizeStoredGate(parsed[i]);
        if (!entry) {
          throw new Error(`decision-gates.json contains malformed entry at index ${i}`);
        }
        sanitized.push(entry);
      }
      // Never discard blocked gates even if more than MAX_GATES exist on disk.
      gates = trimNonBlocked(sanitized);
      corrupted = false;
    } catch (err) {
      corrupted = true;
      if (strict) {
        throw corruptedError(`Decision gate store corrupted or unreadable: ${redactText(err?.message || 'parse error')}`);
      }
    }
  }

  function persist() {
    if (corrupted) {
      throw corruptedError('Refusing to overwrite corrupted decision-gates.json');
    }
    gates = trimNonBlocked(gates);
    writeJson(file, gates);
  }

  // Initial load never wipes existing gates or crashes construction; subsequent ops fail-closed if corrupted.
  loadFromDisk({ strict: false });

  function requestDecisionUnlocked({ taskId, reason, riskLevel = 'high', options, context = null } = {}) {
    loadFromDisk({ strict: true });
    const id = validateTaskId(taskId);
    check(typeof reason === 'string' && reason.trim() && reason.length <= MAX_REASON_CHARS, 'Invalid decision reason', 400);
    const normRisk = String(riskLevel ?? 'high').trim().toLowerCase();
    check(RISK_LEVELS.has(normRisk), 'Invalid riskLevel', 400);

    let cleanOptions = ['approve', 'reject'];
    if (options !== undefined) {
      check(Array.isArray(options) && options.length >= 1 && options.length <= 10, 'Invalid options', 400);
      const seen = new Set();
      cleanOptions = [];
      for (const opt of options) {
        check(typeof opt === 'string' && opt.trim() && opt.length <= 64 && !/[\0\r\n]/.test(opt), 'Invalid option value', 400);
        const clean = redactText(opt.trim());
        if (!seen.has(clean)) {
          seen.add(clean);
          cleanOptions.push(clean);
        }
      }
      check(cleanOptions.length >= 1, 'Options must not be empty', 400);
    }

    const cleanContext = sanitizeContext(context);
    if (cleanContext !== null) {
      check(JSON.stringify(cleanContext).length <= MAX_CONTEXT_CHARS, 'Decision context too large', 400);
    }

    const gate = {
      id: randomUUID(),
      taskId: id,
      reason: redactText(reason.trim()).slice(0, MAX_REASON_CHARS),
      riskLevel: normRisk,
      options: cleanOptions,
      context: cleanContext,
      status: 'blocked',
      createdAt: Date.now(),
      resolvedAt: null,
      decision: null,
      note: ''
    };
    gates.unshift(gate);
    persist();
    return cloneGate(gate);
  }

  function listBlockedUnlocked() {
    loadFromDisk({ strict: true });
    return gates.filter(g => g.status === 'blocked').map(cloneGate);
  }

  function listAllUnlocked(limit = 50) {
    loadFromDisk({ strict: true });
    const count = normalizeLimit(limit);
    const blocked = gates.filter(g => g.status === 'blocked').map(cloneGate);
    const recent = gates.slice(0, count).map(cloneGate);
    return { blockedCount: blocked.length, blocked, recent };
  }

  function resolveDecisionUnlocked(gateId, { decision, note = '' } = {}) {
    loadFromDisk({ strict: true });
    check(typeof gateId === 'string' && UUID_RE.test(gateId), 'Invalid gateId', 400);
    const gate = gates.find(g => g.id === gateId);
    check(Boolean(gate), 'Decision gate not found', 404);
    check(gate.status === 'blocked', 'Decision gate already resolved', 409);
    check(typeof decision === 'string' && decision.trim(), 'Invalid decision', 400);
    const cleanDecision = decision.trim();
    // Fail-closed: strictly require membership in this gate's configured options.
    check(gate.options.includes(cleanDecision), 'Decision not allowed for this gate', 400);
    check(typeof note === 'string' && note.length <= MAX_NOTE_CHARS, 'Invalid note', 400);

    gate.status = 'resolved';
    gate.decision = redactText(cleanDecision).slice(0, 64);
    gate.note = redactText(note.trim()).slice(0, MAX_NOTE_CHARS);
    gate.resolvedAt = Date.now();
    persist();
    return cloneGate(gate);
  }

  function requestDecision(params) {
    return withLock(() => requestDecisionUnlocked(params));
  }

  function requestDecisionAsync(params) {
    return withLockAsync(() => requestDecisionUnlocked(params));
  }

  function listBlocked() {
    if (!existsSync(dirname(file)) && !existsSync(file)) return [];
    return withLock(() => listBlockedUnlocked());
  }

  async function listBlockedAsync() {
    if (!existsSync(dirname(file)) && !existsSync(file)) return [];
    return withLockAsync(() => listBlockedUnlocked());
  }

  function listAll(limit = 50) {
    if (!existsSync(dirname(file)) && !existsSync(file)) return { blockedCount: 0, blocked: [], recent: [] };
    return withLock(() => listAllUnlocked(limit));
  }

  async function listAllAsync(limit = 50) {
    if (!existsSync(dirname(file)) && !existsSync(file)) return { blockedCount: 0, blocked: [], recent: [] };
    return withLockAsync(() => listAllUnlocked(limit));
  }

  function resolveDecision(gateId, params) {
    return withLock(() => resolveDecisionUnlocked(gateId, params));
  }

  function resolveDecisionAsync(gateId, params) {
    return withLockAsync(() => resolveDecisionUnlocked(gateId, params));
  }

  return {
    file,
    requestDecision,
    requestDecisionAsync,
    listBlocked,
    listBlockedAsync,
    listAll,
    listAllAsync,
    resolveDecision,
    resolveDecisionAsync
  };
}
