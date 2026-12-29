import { randomUUID } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  statSync,
  truncateSync,
  unlinkSync,
  writeFileSync,
  writeSync
} from 'node:fs';
import { dirname, join } from 'node:path';
import { check, renameWithRetry, writeJson } from './internal/fs-utils.mjs';
import { redactText } from './redactor.mjs';

export const TASK_STATUSES = Object.freeze(['running', 'interrupted', 'completed', 'failed', 'cancelled']);
export const TERMINAL_TASK_STATUSES = Object.freeze(['completed', 'failed', 'cancelled']);
export const STEP_STATUSES = Object.freeze(['pending', 'running', 'completed', 'failed', 'skipped', 'interrupted']);
export const INPUT_STEP_STATUSES = Object.freeze(['pending', 'running', 'completed', 'failed', 'skipped']);

export const DURABLE_LIMITS = Object.freeze({
  maxTasks: 200,
  maxStepsPerTask: 100,
  maxTypeChars: 64,
  maxTitleChars: 160,
  maxStepNameChars: 80,
  maxStepSummaryChars: 500,
  maxTaskSummaryChars: 1000,
  maxPayloadChars: 8000,
  maxEvidenceChars: 2000,
  maxWalLines: 2000,
  maxNestedDepth: 4,
  maxNestedKeys: 40,
  maxNestedItems: 50
});

const TASK_STATUS_SET = new Set(TASK_STATUSES);
const TERMINAL_STATUS_SET = new Set(TERMINAL_TASK_STATUSES);
const STEP_STATUS_SET = new Set(STEP_STATUSES);
const INPUT_STEP_STATUS_SET = new Set(INPUT_STEP_STATUSES);

const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const TYPE_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$/;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SENSITIVE_KEY_RE = /(?:^|[_-])(?:api[_-]?key|x[_-]?api[_-]?key|access[_-]?key|secret|client[_-]?secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|bearer[_-]?token|id[_-]?token|auth[_-]?token|authorization|cookie|set[_-]?cookie|private[_-]?key)(?:$|[_-])|(?:^|[_-])token$/;

const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
const WINDOWS_TRANSIENT_FS_ERRORS = new Set(['EPERM', 'EACCES', 'EBUSY']);
const POSIX_TRANSIENT_FS_ERRORS = new Set(['EBUSY']);
const LOCK_TIMEOUT_MS = 500;
const LOCK_STALE_MS = 10_000;
const RECLAIM_LOCK_STALE_MS = 2_000;
const RECLAIM_RELEASE_MAX_ATTEMPTS = 5;
const RECLAIM_RELEASE_RETRY_MS = 5;

function sleepMs(ms) {
  if (ms > 0) Atomics.wait(SLEEP_BUF, 0, 0, ms);
}

function isTransientFsError(err, platform = process.platform) {
  const code = err?.code;
  if (!code) return false;
  return platform === 'win32'
    ? WINDOWS_TRANSIENT_FS_ERRORS.has(code)
    : POSIX_TRANSIENT_FS_ERRORS.has(code);
}

function isSensitiveKey(key) {
  const normalized = String(key ?? '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase();
  return SENSITIVE_KEY_RE.test(normalized);
}

function sanitizeSingleLine(value) {
  return String(value ?? '')
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .trim();
}

function sanitizeMultiline(value) {
  return String(value ?? '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .trim();
}

function sanitizeStructured(value, maxStringChars, depth = 0, seen = new WeakSet()) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return redactText(value).slice(0, maxStringChars);
  if (depth >= DURABLE_LIMITS.maxNestedDepth || typeof value !== 'object' || seen.has(value)) return null;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.slice(0, DURABLE_LIMITS.maxNestedItems)
        .map(item => sanitizeStructured(item, maxStringChars, depth + 1, seen));
    }
    const out = {};
    let count = 0;
    for (const [rawKey, rawVal] of Object.entries(value)) {
      if (count >= DURABLE_LIMITS.maxNestedKeys) break;
      if (UNSAFE_KEYS.has(rawKey) || rawVal === undefined) continue;
      const safeKey = sanitizeSingleLine(redactText(rawKey)).slice(0, 80);
      if (!safeKey || UNSAFE_KEYS.has(safeKey)) continue;
      if (isSensitiveKey(rawKey) || isSensitiveKey(safeKey)) {
        out[safeKey] = '[redacted]';
      } else {
        out[safeKey] = sanitizeStructured(rawVal, maxStringChars, depth + 1, seen);
      }
      count++;
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function withTransientFsRetry(fn, {
  maxRetries = 10,
  baseDelayMs = 5,
  maxDelayMs = 120,
  platform = process.platform
} = {}) {
  for (let attempt = 0; ; attempt++) {
    try {
      return fn();
    } catch (err) {
      if (!isTransientFsError(err, platform) || attempt >= maxRetries) {
        throw err;
      }
      sleepMs(Math.min(baseDelayMs * (2 ** attempt), maxDelayMs));
    }
  }
}

function appendBlockWithRetry(file, block, options) {
  mkdirSync(dirname(file), { recursive: true });
  return withTransientFsRetry(() => {
    appendFileSync(file, block, { encoding: 'utf8', mode: 0o600 });
  }, options);
}

function truncateWithRetry(file, size, options) {
  return withTransientFsRetry(() => {
    truncateSync(file, size);
  }, options);
}

function unlinkWithRetry(file, options) {
  return withTransientFsRetry(() => {
    try {
      unlinkSync(file);
    } catch (err) {
      if (err?.code === 'ENOENT') return;
      throw err;
    }
  }, options);
}

function fileNeedsLeadingNewline(file, size) {
  if (size <= 0) return false;
  let fd = null;
  try {
    fd = openSync(file, 'r');
    const buf = Buffer.alloc(1);
    const bytesRead = readSync(fd, buf, 0, 1, size - 1);
    return bytesRead === 1 && buf[0] !== 0x0a;
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function writeTextAtomic(file, content, options) {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  let created = false;
  try {
    writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    created = true;
    renameWithRetry(tmp, file, options);
  } catch (err) {
    if (created || err?.code !== 'EEXIST') {
      try { unlinkSync(tmp); } catch { /* ignore */ }
    }
    throw err;
  }
}

function validateStepName(raw) {
  check(typeof raw === 'string', 'Invalid step name', 400);
  check(!/[\x00-\x1f\x7f\r\n]/.test(raw), 'Step name contains control characters', 400);
  const trimmed = raw.trim();
  check(trimmed.length >= 1 && trimmed.length <= DURABLE_LIMITS.maxStepNameChars, 'Invalid step name length', 400);
  check(!trimmed.startsWith('-') && !UNSAFE_KEYS.has(trimmed), 'Invalid step name', 400);
  const safe = sanitizeSingleLine(redactText(trimmed)).slice(0, DURABLE_LIMITS.maxStepNameChars);
  check(safe.length >= 1, 'Invalid step name', 400);
  return safe;
}

function validateStepSummary(raw) {
  if (raw === undefined || raw === null) return '';
  check(typeof raw === 'string', 'Invalid step summary', 400);
  check(raw.length <= DURABLE_LIMITS.maxStepSummaryChars, `Step summary exceeds ${DURABLE_LIMITS.maxStepSummaryChars} chars`, 400);
  return redactText(sanitizeMultiline(raw)).slice(0, DURABLE_LIMITS.maxStepSummaryChars);
}

function validateTaskSummary(raw) {
  if (raw === undefined || raw === null) return '';
  check(typeof raw === 'string', 'Invalid task summary', 400);
  check(raw.length <= DURABLE_LIMITS.maxTaskSummaryChars, `Task summary exceeds ${DURABLE_LIMITS.maxTaskSummaryChars} chars`, 400);
  return redactText(sanitizeMultiline(raw)).slice(0, DURABLE_LIMITS.maxTaskSummaryChars);
}

function validateEvidence(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === 'string') {
    check(raw.length <= DURABLE_LIMITS.maxEvidenceChars, `Step evidence exceeds ${DURABLE_LIMITS.maxEvidenceChars} chars`, 400);
  }
  const clean = sanitizeStructured(raw, DURABLE_LIMITS.maxEvidenceChars);
  check(JSON.stringify(clean).length <= DURABLE_LIMITS.maxEvidenceChars, `Step evidence exceeds ${DURABLE_LIMITS.maxEvidenceChars} chars`, 400);
  return clean;
}

function validatePayload(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === 'string') {
    check(raw.length <= DURABLE_LIMITS.maxPayloadChars, `Task payload exceeds ${DURABLE_LIMITS.maxPayloadChars} chars`, 400);
  }
  const clean = sanitizeStructured(raw, 1000);
  check(JSON.stringify(clean).length <= DURABLE_LIMITS.maxPayloadChars, `Task payload exceeds ${DURABLE_LIMITS.maxPayloadChars} chars`, 400);
  return clean;
}

function normalizeInitialSteps(rawSteps, now) {
  if (rawSteps === undefined || rawSteps === null) return [];
  check(Array.isArray(rawSteps), 'Invalid steps list', 400);
  check(rawSteps.length <= DURABLE_LIMITS.maxStepsPerTask, `Steps exceed limit (${DURABLE_LIMITS.maxStepsPerTask})`, 400);
  const seen = new Set();
  const normalized = [];
  for (const item of rawSteps) {
    let stepName;
    let status = 'pending';
    let summary = '';
    let evidence = null;
    if (typeof item === 'string') {
      stepName = validateStepName(item);
    } else {
      check(item && typeof item === 'object' && !Array.isArray(item), 'Invalid step entry', 400);
      stepName = validateStepName(item.step);
      if (item.status !== undefined && item.status !== null && item.status !== '') {
        check(typeof item.status === 'string', 'Invalid step status', 400);
        status = item.status.trim().toLowerCase();
        check(INPUT_STEP_STATUS_SET.has(status), 'Unsupported step status', 400);
      }
      summary = validateStepSummary(item.summary);
      evidence = validateEvidence(item.evidence);
    }
    check(!seen.has(stepName), `Duplicate initial step: ${stepName}`, 400);
    seen.add(stepName);
    normalized.push({
      step: stepName,
      status,
      summary,
      evidence,
      createdAt: now,
      updatedAt: now,
      completedAt: status === 'completed' ? now : null
    });
  }
  return normalized;
}

function sanitizeStoredStep(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (typeof raw.step !== 'string' || !raw.step.trim()) return null;
  const step = sanitizeSingleLine(redactText(raw.step)).slice(0, DURABLE_LIMITS.maxStepNameChars);
  if (!step || UNSAFE_KEYS.has(step)) return null;
  const status = typeof raw.status === 'string' && STEP_STATUS_SET.has(raw.status) ? raw.status : 'pending';
  const summary = redactText(sanitizeMultiline(String(raw.summary ?? ''))).slice(0, DURABLE_LIMITS.maxStepSummaryChars);
  const evidence = raw.evidence === undefined || raw.evidence === null
    ? null
    : sanitizeStructured(raw.evidence, DURABLE_LIMITS.maxEvidenceChars);
  const createdAt = typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : 0;
  const updatedAt = typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : createdAt;
  const completedAt = typeof raw.completedAt === 'number' && Number.isFinite(raw.completedAt) ? raw.completedAt : null;
  return { step, status, summary, evidence, createdAt, updatedAt, completedAt };
}

function sanitizeStoredTask(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (typeof raw.id !== 'string' || !UUID_RE.test(raw.id)) return null;
  if (typeof raw.type !== 'string' || !TYPE_RE.test(raw.type)) return null;
  if (typeof raw.title !== 'string' || !raw.title.trim()) return null;
  if (!TASK_STATUS_SET.has(raw.status)) return null;
  const steps = [];
  if (Array.isArray(raw.steps)) {
    for (const entry of raw.steps.slice(0, DURABLE_LIMITS.maxStepsPerTask)) {
      const cleanStep = sanitizeStoredStep(entry);
      if (cleanStep) steps.push(cleanStep);
    }
  }
  const createdAt = typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : 0;
  const updatedAt = typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : createdAt;
  return {
    id: raw.id,
    type: redactText(raw.type).slice(0, DURABLE_LIMITS.maxTypeChars),
    title: sanitizeSingleLine(redactText(raw.title)).slice(0, DURABLE_LIMITS.maxTitleChars),
    status: raw.status,
    payload: raw.payload === undefined || raw.payload === null ? null : sanitizeStructured(raw.payload, 1000),
    steps,
    summary: redactText(sanitizeMultiline(String(raw.summary ?? ''))).slice(0, DURABLE_LIMITS.maxTaskSummaryChars),
    createdAt,
    updatedAt,
    completedAt: typeof raw.completedAt === 'number' && Number.isFinite(raw.completedAt) ? raw.completedAt : null,
    interruptedAt: typeof raw.interruptedAt === 'number' && Number.isFinite(raw.interruptedAt) ? raw.interruptedAt : null,
    resumedAt: typeof raw.resumedAt === 'number' && Number.isFinite(raw.resumedAt) ? raw.resumedAt : null
  };
}

function cloneTask(task) {
  return structuredClone(task);
}

function sortTasksDesc(list) {
  return list.sort((a, b) => (b.updatedAt - a.updatedAt) || (b.createdAt - a.createdAt));
}

export function createDurableTaskStore(dataDir, {
  maxTasks = DURABLE_LIMITS.maxTasks,
  lockTimeoutMs = LOCK_TIMEOUT_MS,
  lockStaleMs = LOCK_STALE_MS,
  writeSnapshotFn = null,
  compactWalFn = null
} = {}) {
  check(typeof dataDir === 'string' && dataDir.trim(), 'Invalid dataDir', 400);
  const taskCap = Number.isInteger(maxTasks) && maxTasks >= 1 && maxTasks <= DURABLE_LIMITS.maxTasks
    ? maxTasks
    : DURABLE_LIMITS.maxTasks;
  const effectiveLockTimeoutMs = Number.isInteger(lockTimeoutMs) && lockTimeoutMs >= 1
    ? Math.min(lockTimeoutMs, 5000)
    : LOCK_TIMEOUT_MS;
  const effectiveLockStaleMs = Number.isInteger(lockStaleMs) && lockStaleMs >= 100
    ? lockStaleMs
    : LOCK_STALE_MS;
  const walFile = join(dataDir, 'durable-tasks.jsonl');
  const snapshotFile = join(dataDir, 'durable-tasks.snapshot.json');
  const lockFile = join(dataDir, 'durable-tasks.lock');
  const reclaimLockFile = `${lockFile}.reclaim`;

  const tasks = new Map();
  let lastSeq = 0;
  let walLineCount = 0;

  function tryCreateLockFile(path, payload) {
    let fd = null;
    try {
      fd = openSync(path, 'wx');
      writeSync(fd, payload);
      return true;
    } catch (err) {
      if (err?.code === 'EEXIST') return false;
      if (process.platform === 'win32' && WINDOWS_TRANSIENT_FS_ERRORS.has(err?.code)) {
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
        unlinkWithRetry(path);
      }
    } catch { /* ignore if already released or reclaimed */ }
  }

  function releaseMainLock(expectedToken, acquiredAt) {
    const nearStale = Date.now() - acquiredAt >= Math.floor(effectiveLockStaleMs / 2);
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
      // Conservative exit: never unlink main lock without holding reclaim lock.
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
    if (Date.now() - st.mtimeMs <= effectiveLockStaleMs) return false;

    const reclaimToken = `${process.pid}:${randomUUID()}`;
    if (!tryCreateLockFile(reclaimLockFile, reclaimToken)) {
      try {
        const rst = statSync(reclaimLockFile);
        if (Date.now() - rst.mtimeMs > RECLAIM_LOCK_STALE_MS) {
          const oldReclaim = readFileSync(reclaimLockFile, 'utf8');
          const rst2 = statSync(reclaimLockFile);
          if (Date.now() - rst2.mtimeMs > RECLAIM_LOCK_STALE_MS && readFileSync(reclaimLockFile, 'utf8') === oldReclaim) {
            unlinkWithRetry(reclaimLockFile);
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
      if (Date.now() - st2.mtimeMs <= effectiveLockStaleMs) {
        return false;
      }
      let staleToken;
      try {
        staleToken = readFileSync(lockFile, 'utf8');
      } catch {
        return false;
      }
      try {
        const st3 = statSync(lockFile);
        if (Date.now() - st3.mtimeMs <= effectiveLockStaleMs) {
          return false;
        }
        if (readFileSync(lockFile, 'utf8') === staleToken) {
          unlinkWithRetry(lockFile);
          return true;
        }
      } catch { /* ignore */ }
      return false;
    } finally {
      releaseOwnLock(reclaimLockFile, reclaimToken);
    }
  }

  function withLock(fn) {
    mkdirSync(dirname(lockFile), { recursive: true });
    const deadline = Date.now() + effectiveLockTimeoutMs;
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
        throw Object.assign(new Error('Durable task store lock timeout'), { status: 503, code: 'DURABLE_LOCK_TIMEOUT' });
      }
      const slice = Math.min(4 + attempt * 2, 16, remaining);
      attempt++;
      sleepMs(slice);
    }
    try {
      return fn();
    } finally {
      releaseMainLock(token, acquiredAt);
    }
  }

  function trimInactiveTasksIfNeeded() {
    if (tasks.size <= taskCap) return true;
    const evictable = [...tasks.values()]
      .filter(t => TERMINAL_STATUS_SET.has(t.status))
      .sort((a, b) => (a.updatedAt - b.updatedAt) || (a.createdAt - b.createdAt));
    while (tasks.size > taskCap && evictable.length > 0) {
      const oldest = evictable.shift();
      tasks.delete(oldest.id);
    }
    return tasks.size <= taskCap;
  }

  function applyStepUpdateToTask(task, stepEntry, ts, { resumeIfInterrupted = true } = {}) {
    const existingIdx = task.steps.findIndex(s => s.step === stepEntry.step);
    if (existingIdx >= 0) {
      const existing = task.steps[existingIdx];
      if (existing.status === 'completed') {
        // Idempotent replay of an already completed checkpoint preserves original completed evidence/timestamp.
        if (stepEntry.status === 'completed') {
          if (resumeIfInterrupted && task.status === 'interrupted') {
            task.status = 'running';
            task.resumedAt = ts;
            task.updatedAt = ts;
          }
          return { idempotent: true };
        }
        check(false, `Step "${stepEntry.step}" is already completed`, 409);
      }
      task.steps[existingIdx] = {
        ...existing,
        status: stepEntry.status,
        summary: stepEntry.summary,
        evidence: stepEntry.evidence,
        updatedAt: ts,
        completedAt: stepEntry.status === 'completed' ? ts : existing.completedAt
      };
    } else {
      check(task.steps.length < DURABLE_LIMITS.maxStepsPerTask, `Steps exceed limit (${DURABLE_LIMITS.maxStepsPerTask})`, 400);
      task.steps.push({
        step: stepEntry.step,
        status: stepEntry.status,
        summary: stepEntry.summary,
        evidence: stepEntry.evidence,
        createdAt: ts,
        updatedAt: ts,
        completedAt: stepEntry.status === 'completed' ? ts : null
      });
    }
    if (resumeIfInterrupted && task.status === 'interrupted') {
      task.status = 'running';
      task.resumedAt = ts;
    }
    task.updatedAt = ts;
    return { idempotent: false };
  }

  function applyWalRecord(record) {
    if (!record || typeof record !== 'object' || Array.isArray(record)) return;
    const op = record.op;
    const ts = typeof record.ts === 'number' && Number.isFinite(record.ts) ? record.ts : Date.now();

    if (op === 'task_snapshot' || op === 'task_created') {
      const cleanTask = sanitizeStoredTask(record.task);
      if (!cleanTask) return;
      tasks.set(cleanTask.id, cleanTask);
      trimInactiveTasksIfNeeded();
      return;
    }

    if (typeof record.taskId !== 'string' || !UUID_RE.test(record.taskId)) return;
    const task = tasks.get(record.taskId);
    if (!task) return;

    if (op === 'step_appended') {
      const cleanStep = sanitizeStoredStep(record.step);
      if (!cleanStep) return;
      if (TERMINAL_STATUS_SET.has(task.status)) return;
      try {
        applyStepUpdateToTask(task, cleanStep, ts, { resumeIfInterrupted: true });
      } catch {
        // Ignore non-applicable replay step without corrupting recovery.
      }
      return;
    }

    if (op === 'task_interrupted') {
      if (task.status !== 'running') return;
      task.status = 'interrupted';
      task.interruptedAt = ts;
      task.updatedAt = ts;
      for (const s of task.steps) {
        if (s.status === 'running') {
          s.status = 'interrupted';
          s.updatedAt = ts;
        }
      }
      return;
    }

    if (op === 'task_completed') {
      if (TERMINAL_STATUS_SET.has(task.status)) return;
      if (!TERMINAL_STATUS_SET.has(record.status)) return;
      task.status = record.status;
      task.summary = redactText(sanitizeMultiline(String(record.summary ?? ''))).slice(0, DURABLE_LIMITS.maxTaskSummaryChars);
      task.completedAt = ts;
      task.updatedAt = ts;
    }
  }

  function loadFromDisk() {
    tasks.clear();
    lastSeq = 0;
    walLineCount = 0;

    let snapshotLoaded = false;
    if (existsSync(snapshotFile)) {
      try {
        const parsed = JSON.parse(readFileSync(snapshotFile, 'utf8'));
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Array.isArray(parsed.tasks)) {
          const snapSeq = Number.isInteger(parsed.lastSeq) && parsed.lastSeq >= 0 ? parsed.lastSeq : 0;
          for (const rawTask of parsed.tasks) {
            const clean = sanitizeStoredTask(rawTask);
            if (clean) tasks.set(clean.id, clean);
          }
          lastSeq = snapSeq;
          snapshotLoaded = true;
        }
      } catch {
        // Fall back to full WAL replay if snapshot is missing or corrupted.
        tasks.clear();
        lastSeq = 0;
        snapshotLoaded = false;
      }
    }

    if (existsSync(walFile)) {
      const rawWal = readFileSync(walFile, 'utf8');
      for (const line of rawWal.split(/\r?\n/)) {
        if (!line.trim()) continue;
        walLineCount++;
        let record;
        try {
          record = JSON.parse(line);
        } catch {
          // Skip truncated/corrupted trailing WAL line from a crash.
          continue;
        }
        const recSeq = Number.isInteger(record?.seq) && record.seq > 0 ? record.seq : 0;
        if (snapshotLoaded && recSeq > 0 && recSeq <= lastSeq) {
          continue;
        }
        applyWalRecord(record);
        if (recSeq > lastSeq) lastSeq = recSeq;
      }
    }
    trimInactiveTasksIfNeeded();
  }

  function writeSnapshot() {
    const snapshot = {
      schemaVersion: 1,
      lastSeq,
      updatedAt: Date.now(),
      tasks: sortTasksDesc([...tasks.values()]).map(cloneTask)
    };
    if (typeof writeSnapshotFn === 'function') {
      writeSnapshotFn(snapshotFile, snapshot);
    } else {
      writeJson(snapshotFile, snapshot);
    }
  }

  function compactWal() {
    const lines = sortTasksDesc([...tasks.values()]).map(task => JSON.stringify({
      seq: lastSeq,
      op: 'task_snapshot',
      ts: task.updatedAt,
      taskId: task.id,
      task
    }));
    const content = lines.length ? lines.join('\n') + '\n' : '';
    if (typeof compactWalFn === 'function') {
      compactWalFn(walFile, content);
    } else {
      writeTextAtomic(walFile, content);
    }
    walLineCount = lines.length;
  }

  function rollbackWalFile(walExistedBefore, prevWalSize, prevWalContent = null) {
    if (!walExistedBefore) {
      if (!existsSync(walFile)) return;
      try {
        unlinkWithRetry(walFile);
        return;
      } catch {
        // Fall back to zero-length truncation if unlink is transiently blocked.
      }
      try {
        if (statSync(walFile).size !== 0) truncateWithRetry(walFile, 0);
      } catch { /* best-effort rollback */ }
      return;
    }
    try {
      const currentSize = existsSync(walFile) ? statSync(walFile).size : -1;
      if (currentSize > prevWalSize) {
        truncateWithRetry(walFile, prevWalSize);
      } else if (currentSize !== prevWalSize && prevWalContent !== null) {
        // Never zero-pad via truncate when WAL shrank or disappeared (e.g. failed compactWal).
        writeTextAtomic(walFile, prevWalContent);
      }
    } catch { /* best-effort rollback */ }
  }

  function commitWalRecords(walPayloads) {
    if (!walPayloads.length) return;
    const prevLastSeq = lastSeq;
    const prevWalLineCount = walLineCount;
    const walExistedBefore = existsSync(walFile);
    const prevWalSize = walExistedBefore ? statSync(walFile).size : 0;
    const willCompact = (prevWalLineCount + walPayloads.length) > DURABLE_LIMITS.maxWalLines;
    const prevWalContent = willCompact && walExistedBefore ? readFileSync(walFile, 'utf8') : null;
    const snapExistedBefore = willCompact && existsSync(snapshotFile);
    const prevSnapshotContent = snapExistedBefore ? readFileSync(snapshotFile, 'utf8') : null;

    let walAppended = false;
    let snapshotWritten = false;
    try {
      const lines = [];
      let nextSeq = prevLastSeq;
      for (const walPayload of walPayloads) {
        nextSeq++;
        lines.push(JSON.stringify({ seq: nextSeq, ...walPayload }));
      }
      const prefix = walExistedBefore && fileNeedsLeadingNewline(walFile, prevWalSize) ? '\n' : '';
      appendBlockWithRetry(walFile, prefix + lines.join('\n') + '\n');
      walAppended = true;
      lastSeq = nextSeq;
      walLineCount = prevWalLineCount + lines.length;
      writeSnapshot();
      snapshotWritten = true;
      if (walLineCount > DURABLE_LIMITS.maxWalLines) {
        compactWal();
      }
    } catch (err) {
      lastSeq = prevLastSeq;
      walLineCount = prevWalLineCount;
      if (snapshotWritten) {
        try {
          if (snapExistedBefore && prevSnapshotContent !== null) {
            writeTextAtomic(snapshotFile, prevSnapshotContent);
          } else if (existsSync(snapshotFile)) {
            unlinkWithRetry(snapshotFile);
          }
        } catch { /* best-effort restore */ }
      }
      if (walAppended || existsSync(walFile)) {
        rollbackWalFile(walExistedBefore, prevWalSize, prevWalContent);
      }
      throw err;
    }
  }

  function commitWalAndSnapshot(walPayload) {
    commitWalRecords([walPayload]);
  }

  loadFromDisk();

  function createTask({ type, title, payload = null, steps = [] } = {}) {
    return withLock(() => {
      loadFromDisk();
      check(typeof type === 'string' && TYPE_RE.test(type.trim()), 'Invalid task type', 400);
      const cleanType = redactText(type.trim()).slice(0, DURABLE_LIMITS.maxTypeChars);
      check(TYPE_RE.test(cleanType), 'Invalid task type', 400);

      check(typeof title === 'string', 'Invalid task title', 400);
      check(title.trim().length >= 1 && title.length <= DURABLE_LIMITS.maxTitleChars, `Task title must be 1..${DURABLE_LIMITS.maxTitleChars} chars`, 400);
      const cleanTitle = sanitizeSingleLine(redactText(title)).slice(0, DURABLE_LIMITS.maxTitleChars);
      check(cleanTitle.length >= 1, 'Invalid task title', 400);

      const cleanPayload = validatePayload(payload);
      const now = Date.now();
      const cleanSteps = normalizeInitialSteps(steps, now);

      // Ensure capacity against latest disk state before writing to WAL.
      if (tasks.size >= taskCap) {
        const hasEvictable = [...tasks.values()].some(t => TERMINAL_STATUS_SET.has(t.status));
        check(hasEvictable, `Active durable task capacity reached (${taskCap})`, 429);
      }

      const task = {
        id: randomUUID(),
        type: cleanType,
        title: cleanTitle,
        status: 'running',
        payload: cleanPayload,
        steps: cleanSteps,
        summary: '',
        createdAt: now,
        updatedAt: now,
        completedAt: null,
        interruptedAt: null,
        resumedAt: null
      };

      const backupTasks = new Map(tasks);
      tasks.set(task.id, task);
      trimInactiveTasksIfNeeded();
      try {
        commitWalAndSnapshot({ op: 'task_created', ts: now, taskId: task.id, task: cloneTask(task) });
      } catch (err) {
        tasks.clear();
        for (const [k, v] of backupTasks) tasks.set(k, v);
        throw err;
      }
      return cloneTask(task);
    });
  }

  function appendStep(taskId, { step, status = 'completed', summary = '', evidence = null } = {}) {
    return withLock(() => {
      loadFromDisk();
      check(typeof taskId === 'string' && UUID_RE.test(taskId), 'Invalid taskId', 400);
      const task = tasks.get(taskId);
      check(Boolean(task), 'Task not found', 404);
      check(!TERMINAL_STATUS_SET.has(task.status), `Cannot append step to ${task.status} task`, 409);

      const cleanStepName = validateStepName(step);
      check(typeof status === 'string', 'Invalid step status', 400);
      const cleanStatus = status.trim().toLowerCase();
      check(INPUT_STEP_STATUS_SET.has(cleanStatus), 'Unsupported step status', 400);
      const cleanSummary = validateStepSummary(summary);
      const cleanEvidence = validateEvidence(evidence);

      const now = Date.now();
      const stepEntry = {
        step: cleanStepName,
        status: cleanStatus,
        summary: cleanSummary,
        evidence: cleanEvidence,
        createdAt: now,
        updatedAt: now,
        completedAt: cleanStatus === 'completed' ? now : null
      };

      const snapshotBefore = cloneTask(task);
      const outcome = applyStepUpdateToTask(task, stepEntry, now, { resumeIfInterrupted: true });
      if (outcome.idempotent && snapshotBefore.status === task.status) {
        return cloneTask(task);
      }

      try {
        commitWalAndSnapshot({ op: 'step_appended', ts: now, taskId: task.id, step: stepEntry });
      } catch (err) {
        tasks.set(task.id, snapshotBefore);
        throw err;
      }
      return cloneTask(task);
    });
  }

  function completeTask(taskId, { status = 'completed', summary = '' } = {}) {
    return withLock(() => {
      loadFromDisk();
      check(typeof taskId === 'string' && UUID_RE.test(taskId), 'Invalid taskId', 400);
      const task = tasks.get(taskId);
      check(Boolean(task), 'Task not found', 404);
      check(!TERMINAL_STATUS_SET.has(task.status), `Task is already ${task.status}`, 409);

      check(typeof status === 'string', 'Invalid completion status', 400);
      const cleanStatus = status.trim().toLowerCase();
      check(TERMINAL_STATUS_SET.has(cleanStatus), 'Completion status must be completed, failed, or cancelled', 400);
      const cleanSummary = validateTaskSummary(summary);

      const now = Date.now();
      const snapshotBefore = cloneTask(task);
      task.status = cleanStatus;
      task.summary = cleanSummary;
      task.completedAt = now;
      task.updatedAt = now;

      try {
        commitWalAndSnapshot({ op: 'task_completed', ts: now, taskId: task.id, status: cleanStatus, summary: cleanSummary });
      } catch (err) {
        tasks.set(task.id, snapshotBefore);
        throw err;
      }
      return cloneTask(task);
    });
  }

  function listTasks({ status, limit } = {}) {
    let filterStatus = null;
    if (status !== undefined && status !== null && String(status).trim() !== '') {
      check(typeof status === 'string', 'Invalid status filter', 400);
      const norm = status.trim().toLowerCase();
      check(TASK_STATUS_SET.has(norm), 'Unsupported task status filter', 400);
      filterStatus = norm;
    }

    let count = 50;
    if (limit !== undefined && limit !== null && String(limit).trim() !== '') {
      const parsed = Number(limit);
      check(Number.isInteger(parsed) && parsed >= 1, 'Invalid limit parameter', 400);
      count = Math.min(parsed, taskCap);
    }

    if (!existsSync(walFile) && !existsSync(snapshotFile)) {
      tasks.clear();
      lastSeq = 0;
      walLineCount = 0;
      return [];
    }

    return withLock(() => {
      loadFromDisk();
      const filtered = [...tasks.values()].filter(t => !filterStatus || t.status === filterStatus);
      return sortTasksDesc(filtered).slice(0, count).map(cloneTask);
    });
  }

  function getTask(taskId, { strictId = false } = {}) {
    const valid = typeof taskId === 'string' && UUID_RE.test(taskId);
    if (!valid) {
      if (strictId) check(false, 'Invalid taskId', 400);
      return null;
    }
    if (!existsSync(walFile) && !existsSync(snapshotFile)) {
      tasks.clear();
      lastSeq = 0;
      walLineCount = 0;
      return null;
    }
    return withLock(() => {
      loadFromDisk();
      const found = tasks.get(taskId);
      return found ? cloneTask(found) : null;
    });
  }

  function recoverInterrupted() {
    return withLock(() => {
      loadFromDisk();
      const now = Date.now();
      const backups = new Map();
      const walPayloads = [];
      const recovered = [];

      for (const task of tasks.values()) {
        if (task.status !== 'running') continue;
        backups.set(task.id, cloneTask(task));
        task.status = 'interrupted';
        task.interruptedAt = now;
        task.updatedAt = now;
        for (const s of task.steps) {
          if (s.status === 'running') {
            s.status = 'interrupted';
            s.updatedAt = now;
          }
        }
        walPayloads.push({
          op: 'task_interrupted',
          ts: now,
          taskId: task.id
        });
        recovered.push(cloneTask(task));
      }

      if (walPayloads.length > 0) {
        try {
          commitWalRecords(walPayloads);
        } catch (err) {
          for (const [id, snapshotBefore] of backups) {
            tasks.set(id, snapshotBefore);
          }
          throw err;
        }
      }

      return {
        recoveredCount: recovered.length,
        taskIds: recovered.map(t => t.id),
        tasks: recovered
      };
    });
  }

  return {
    walFile,
    snapshotFile,
    lockFile,
    createTask,
    appendStep,
    completeTask,
    listTasks,
    getTask,
    recoverInterrupted
  };
}
