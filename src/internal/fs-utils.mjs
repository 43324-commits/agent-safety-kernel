import { randomUUID } from 'node:crypto';
import { mkdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { redactText } from '../redactor.mjs';

const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
const WINDOWS_TRANSIENT_FS_ERRORS = new Set(['EPERM', 'EACCES', 'EBUSY']);
const POSIX_TRANSIENT_FS_ERRORS = new Set(['EBUSY']);

function sleepMs(ms) {
  if (ms > 0) Atomics.wait(SLEEP_BUF, 0, 0, ms);
}

function isTransientRenameError(err, platform = process.platform) {
  const code = err?.code;
  if (!code) return false;
  return platform === 'win32'
    ? WINDOWS_TRANSIENT_FS_ERRORS.has(code)
    : POSIX_TRANSIENT_FS_ERRORS.has(code);
}

function cleanupTempFile(tmp, { unlinkFn = unlinkSync, sleepFn = sleepMs, platform = process.platform } = {}) {
  for (let attempt = 0; attempt <= 3; attempt++) {
    try {
      unlinkFn(tmp);
      return;
    } catch (err) {
      if (err?.code === 'ENOENT' || !isTransientRenameError(err, platform) || attempt >= 3) {
        return;
      }
      sleepFn(Math.min(5 * (2 ** attempt), 40));
    }
  }
}

export function renameWithRetry(src, dst, {
  maxRetries = 10,
  baseDelayMs = 5,
  maxDelayMs = 120,
  renameFn = renameSync,
  sleepFn = sleepMs,
  platform = process.platform
} = {}) {
  const retries = Number.isInteger(maxRetries) && maxRetries >= 0 ? maxRetries : 10;
  for (let attempt = 0; ; attempt++) {
    try {
      renameFn(src, dst);
      return;
    } catch (err) {
      if (!isTransientRenameError(err, platform) || attempt >= retries) {
        throw err;
      }
      sleepFn(Math.min(baseDelayMs * (2 ** attempt), maxDelayMs));
    }
  }
}

export function writeJson(file, data, options) {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  let created = false;
  try {
    writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600, flag: 'wx' });
    created = true;
    renameWithRetry(tmp, file, options);
  } catch (err) {
    if (created || err?.code !== 'EEXIST') {
      cleanupTempFile(tmp, options);
    }
    throw err;
  }
}

export function check(ok, message = 'Invalid request', status = 400) {
  if (!ok) throw Object.assign(new Error(message), { status });
}

export function isLoopbackHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

export function publicMcpUrl(raw) {
  try {
    const u = new URL(raw);
    const path = u.pathname.split('/').map(part => part.length > 24 ? '[redacted]' : redactText(part)).join('/');
    return `${u.protocol}//${u.host}${path || '/'}${u.search ? '?[redacted]' : ''}`;
  } catch {
    return '';
  }
}
