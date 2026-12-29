import { execFile } from 'node:child_process';
import {
  closeSync,
  copyFileSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readlinkSync,
  readSync,
  realpathSync,
  statSync,
  symlinkSync,
  unlinkSync
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep, win32, posix } from 'node:path';
import { promisify } from 'node:util';
import { check } from './internal/fs-utils.mjs';
import { redactText } from './redactor.mjs';

const execFileAsync = promisify(execFile);

const TASK_ID_RE = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$/;
const SENSITIVE_SEGMENT_RE = /(?:^\.git$|^\.env(?:$|\.)|^\.npmrc$|^\.netrc$|^\.pypirc$|^id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$|secret|key|token|cookie|credential|password|passwd|\.(?:pem|pfx|p12|jks|kdbx)$)/i;
const WINDOWS_RESERVED_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i;
const BAD_REF_RE = /[\x00-\x1f\x7f\s~^:?*[\\]|\.\.|^\/|\/$|\/\/|@\{/;
const MAX_INCLUDE_LINES = 200;
const MAX_INCLUDE_FILE_BYTES = 64 * 1024;
const MAX_COPIED_FILES = 200;
const MAX_TRAVERSED_DIRS = 200;
const MAX_COPY_DEPTH = 16;
const MAX_NM_SCAN_DEPTH = 6;
const MAX_NM_SCAN_DIRS = 500;
const MAX_COPY_BYTES = 10 * 1024 * 1024;
const MAX_TOTAL_COPY_BYTES = 50 * 1024 * 1024;
const GIT_TIMEOUT_MS = 30_000;
const RAW_BRANCH = Symbol('rawBranch');

function realPath(p) {
  return typeof realpathSync.native === 'function' ? realpathSync.native(p) : realpathSync(p);
}

function normForCompare(p) {
  const abs = resolve(p);
  if (process.platform === 'win32') {
    return abs.replace(/^\\\\\?\\/, '').toLowerCase();
  }
  return abs;
}

function isInside(parentDir, targetPath, { allowEqual = false } = {}) {
  const parent = normForCompare(parentDir);
  const target = normForCompare(targetPath);
  const rel = relative(parent, target);
  if (!rel) return allowEqual;
  const outside = rel === '..' || rel.startsWith('..' + sep) || rel.startsWith('../') || rel.startsWith('..\\') || isAbsolute(rel);
  return !outside;
}

function isTaskBranch(branch) {
  return typeof branch === 'string' && branch.startsWith('task/') && TASK_ID_RE.test(branch.slice(5));
}

function stripTrailingDotsAndSpaces(seg) {
  return String(seg ?? '').replace(/[. ]+$/, '');
}

function hasTrailingDotOrSpace(seg) {
  return /[. ]$/.test(seg);
}

function isTraversalSegment(seg) {
  if (seg === '' || seg === '.' || seg === '..') return true;
  const stripped = stripTrailingDotsAndSpaces(seg);
  return stripped === '' || stripped === '.' || stripped === '..';
}

function isReservedOrAdsSegment(seg) {
  if (seg.includes(':') || /[\x00-\x1f\x7f]/.test(seg)) return true;
  const stripped = stripTrailingDotsAndSpaces(seg);
  return WINDOWS_RESERVED_RE.test(seg) || WINDOWS_RESERVED_RE.test(stripped);
}

function isUnsafeSegment(seg) {
  return isTraversalSegment(seg) || isReservedOrAdsSegment(seg) || hasTrailingDotOrSpace(seg);
}

function isSensitiveSegment(seg) {
  if (SENSITIVE_SEGMENT_RE.test(seg)) return true;
  const stripped = stripTrailingDotsAndSpaces(seg);
  return stripped.length > 0 && SENSITIVE_SEGMENT_RE.test(stripped);
}

export function validateTaskId(taskId) {
  check(
    typeof taskId === 'string' && TASK_ID_RE.test(taskId),
    'Invalid taskId: must match [a-zA-Z0-9_-]{1,64} and not start with "-"',
    400
  );
  return taskId;
}

function validateBaseRef(baseRef) {
  const ref = baseRef === undefined || baseRef === null || baseRef === '' ? 'HEAD' : String(baseRef).trim();
  check(
    ref.length > 0 &&
    ref.length <= 200 &&
    !ref.startsWith('-') &&
    !ref.endsWith('.lock') &&
    !ref.endsWith('.') &&
    !BAD_REF_RE.test(ref),
    'Invalid baseRef',
    400
  );
  return ref;
}

function validateRepoDir(repoDir) {
  check(typeof repoDir === 'string' && repoDir.trim() && !repoDir.includes('\0'), 'Invalid repoDir', 400);
  const resolved = resolve(repoDir);
  check(existsSync(resolved) && statSync(resolved).isDirectory(), 'repoDir does not exist', 400);
  return resolved;
}

async function runGit(repoDir, args) {
  try {
    const { stdout, stderr } = await execFileAsync('git', ['-C', repoDir, ...args], {
      windowsHide: true,
      timeout: GIT_TIMEOUT_MS,
      maxBuffer: 4 * 1024 * 1024
    });
    return { stdout: String(stdout ?? ''), stderr: String(stderr ?? '') };
  } catch (err) {
    const detail = redactText(err?.stderr || err?.stdout || err?.message || 'git command failed').slice(0, 600);
    throw Object.assign(new Error(`git failed: ${detail}`), { status: 500, code: 'GIT_ERROR' });
  }
}

export function parseWorktreeInclude(content) {
  const allowed = [];
  const rejected = [];
  const seen = new Set();
  const lines = String(content ?? '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (i >= MAX_INCLUDE_LINES) {
      rejected.push({ entry: `line:${i + 1}`, reason: 'line_limit' });
      break;
    }
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;
    if (raw.includes('\0') || /[\x01-\x1f\x7f]/.test(raw)) {
      rejected.push({ entry: redactText(raw), reason: 'control_char' });
      continue;
    }
    if (raw.startsWith('-')) {
      rejected.push({ entry: redactText(raw), reason: 'leading_dash' });
      continue;
    }
    if (
      isAbsolute(raw) ||
      win32.isAbsolute(raw) ||
      posix.isAbsolute(raw) ||
      /^[a-zA-Z]:/.test(raw) ||
      raw.startsWith('\\\\')
    ) {
      rejected.push({ entry: redactText(raw), reason: 'absolute_path' });
      continue;
    }
    const normalized = raw.replace(/\\/g, '/').replace(/\/+$/, '');
    if (!normalized) continue;
    const segments = normalized.split('/');
    if (segments.some(isTraversalSegment)) {
      rejected.push({ entry: redactText(raw), reason: 'path_traversal' });
      continue;
    }
    if (segments.some(isReservedOrAdsSegment)) {
      rejected.push({ entry: redactText(raw), reason: 'reserved_or_ads' });
      continue;
    }
    if (segments.some(isSensitiveSegment)) {
      rejected.push({ entry: redactText(raw), reason: 'sensitive_name' });
      continue;
    }
    if (segments.some(hasTrailingDotOrSpace)) {
      rejected.push({ entry: redactText(raw), reason: 'trailing_dot_or_space' });
      continue;
    }
    const key = process.platform === 'win32' ? normalized.toLowerCase() : normalized;
    if (seen.has(key)) continue;
    seen.add(key);
    allowed.push(normalized);
  }
  return { allowed, rejected };
}

function validateAndEnsureDstParent(worktreeReal, segments) {
  let current = worktreeReal;
  for (let i = 0; i < segments.length - 1; i++) {
    const next = join(current, segments[i]);
    if (!isInside(worktreeReal, next)) {
      return { ok: false, reason: 'path_traversal' };
    }
    let lst = null;
    try {
      lst = lstatSync(next);
    } catch (err) {
      if (err?.code !== 'ENOENT') return { ok: false, reason: 'dst_stat_failed' };
    }
    if (lst) {
      if (lst.isSymbolicLink()) return { ok: false, reason: 'dst_symlink_blocked' };
      if (!lst.isDirectory()) return { ok: false, reason: 'dst_not_directory' };
    } else {
      mkdirSync(next);
    }
    let curReal;
    try {
      curReal = realPath(next);
    } catch {
      return { ok: false, reason: 'dst_stat_failed' };
    }
    if (!isInside(worktreeReal, curReal)) {
      return { ok: false, reason: 'dst_symlink_blocked' };
    }
    current = curReal;
  }
  return { ok: true, parentReal: current };
}

function checkNoAncestorSymlink(rootReal, targetPath) {
  const rel = relative(rootReal, targetPath);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) return false;
  const parts = rel.split(/[\\/]+/).filter(Boolean);
  let cur = rootReal;
  for (const part of parts) {
    cur = join(cur, part);
    let lst;
    try {
      lst = lstatSync(cur);
    } catch (err) {
      if (err?.code === 'ENOENT') return true;
      return false;
    }
    if (lst.isSymbolicLink()) return false;
  }
  return true;
}

function copyIncludeEntry({ repoReal, worktreeReal, entry, copied, rejected, state, depth = 0 }) {
  const segments = entry.split('/');
  if (segments.some(isSensitiveSegment)) {
    rejected.push({ entry: redactText(entry), reason: 'sensitive_name' });
    return;
  }
  if (segments.some(isUnsafeSegment)) {
    rejected.push({ entry: redactText(entry), reason: 'reserved_or_ads' });
    return;
  }
  if (depth > MAX_COPY_DEPTH || segments.length > MAX_COPY_DEPTH) {
    rejected.push({ entry: redactText(entry), reason: 'max_depth' });
    return;
  }
  const srcPath = resolve(repoReal, entry);
  const dstPath = resolve(worktreeReal, entry);
  if (!isInside(repoReal, srcPath) || !isInside(worktreeReal, dstPath)) {
    rejected.push({ entry: redactText(entry), reason: 'path_traversal' });
    return;
  }
  if (!checkNoAncestorSymlink(repoReal, srcPath)) {
    rejected.push({ entry: redactText(entry), reason: 'symlink_blocked' });
    return;
  }
  let lst;
  try {
    lst = lstatSync(srcPath);
  } catch (err) {
    if (err?.code === 'ENOENT') return;
    rejected.push({ entry: redactText(entry), reason: 'src_stat_failed' });
    return;
  }
  if (lst.isSymbolicLink()) {
    rejected.push({ entry: redactText(entry), reason: 'symlink_blocked' });
    return;
  }
  let srcReal;
  try {
    srcReal = realPath(srcPath);
  } catch {
    return;
  }
  if (!isInside(repoReal, srcReal)) {
    rejected.push({ entry: redactText(entry), reason: 'path_traversal' });
    return;
  }
  if (lst.isDirectory()) {
    if (depth >= MAX_COPY_DEPTH) {
      rejected.push({ entry: redactText(entry), reason: 'max_depth' });
      return;
    }
    if (state.dirs >= MAX_TRAVERSED_DIRS) {
      rejected.push({ entry: redactText(entry), reason: 'dir_limit' });
      return;
    }
    state.dirs++;
    const children = readdirSync(srcPath);
    for (const child of children) {
      if (state.count >= MAX_COPIED_FILES) {
        rejected.push({ entry: redactText(`${entry}/${child}`), reason: 'file_limit' });
        return;
      }
      if (state.dirs >= MAX_TRAVERSED_DIRS) {
        rejected.push({ entry: redactText(`${entry}/${child}`), reason: 'dir_limit' });
        return;
      }
      copyIncludeEntry({
        repoReal,
        worktreeReal,
        entry: `${entry}/${child}`,
        copied,
        rejected,
        state,
        depth: depth + 1
      });
    }
    return;
  }
  if (!lst.isFile()) return;
  if (state.count >= MAX_COPIED_FILES) {
    rejected.push({ entry: redactText(entry), reason: 'file_limit' });
    return;
  }
  if (lst.size > MAX_COPY_BYTES) {
    rejected.push({ entry: redactText(entry), reason: 'file_too_large' });
    return;
  }
  if (state.bytes + lst.size > MAX_TOTAL_COPY_BYTES) {
    rejected.push({ entry: redactText(entry), reason: 'total_size_limit' });
    return;
  }

  // Validate and create destination parent directories without following symlinks/junctions
  const parentCheck = validateAndEnsureDstParent(worktreeReal, segments);
  if (!parentCheck.ok) {
    rejected.push({ entry: redactText(entry), reason: parentCheck.reason });
    return;
  }
  const safeDst = join(parentCheck.parentReal, segments[segments.length - 1]);
  if (!isInside(worktreeReal, safeDst)) {
    rejected.push({ entry: redactText(entry), reason: 'path_traversal' });
    return;
  }
  let dstLst = null;
  try {
    dstLst = lstatSync(safeDst);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      rejected.push({ entry: redactText(entry), reason: 'dst_stat_failed' });
      return;
    }
  }
  if (dstLst) {
    if (dstLst.isSymbolicLink()) {
      rejected.push({ entry: redactText(entry), reason: 'dst_symlink_blocked' });
      return;
    }
    if (dstLst.isDirectory()) {
      rejected.push({ entry: redactText(entry), reason: 'dst_is_directory' });
      return;
    }
  }

  copyFileSync(srcReal, safeDst);
  state.count++;
  state.bytes += lst.size;
  copied.push(entry);
}

function parsePorcelainWorktrees(stdout) {
  const results = [];
  let current = null;
  for (const rawLine of String(stdout ?? '').split(/\r?\n/)) {
    if (!rawLine) {
      if (current) {
        results.push(current);
        current = null;
      }
      continue;
    }
    if (rawLine.startsWith('worktree ')) {
      if (current) results.push(current);
      current = {
        path: rawLine.slice('worktree '.length),
        head: '',
        branch: '',
        detached: false,
        bare: false,
        locked: false,
        prunable: false
      };
    } else if (!current) {
      continue;
    } else if (rawLine.startsWith('HEAD ')) {
      current.head = rawLine.slice('HEAD '.length).trim();
    } else if (rawLine.startsWith('branch ')) {
      const rawRef = rawLine.slice('branch '.length).trim().replace(/^refs\/heads\//, '');
      current[RAW_BRANCH] = rawRef;
      current.branch = redactText(rawRef);
    } else if (rawLine === 'detached') {
      current.detached = true;
    } else if (rawLine === 'bare') {
      current.bare = true;
    } else if (rawLine === 'locked' || rawLine.startsWith('locked ')) {
      current.locked = true;
      const reason = rawLine.slice('locked'.length).trim();
      if (reason) current.lockReason = redactText(reason);
    } else if (rawLine === 'prunable' || rawLine.startsWith('prunable ')) {
      current.prunable = true;
      const reason = rawLine.slice('prunable'.length).trim();
      if (reason) current.pruneReason = redactText(reason);
    }
  }
  if (current) results.push(current);
  return results;
}

function readIncludeFileSafe(repoReal, includeFile) {
  if (includeFile !== undefined && includeFile !== null && includeFile !== '') {
    check(typeof includeFile === 'string' && !includeFile.includes('\0'), 'Invalid includeFile', 400);
  }
  const includePath = includeFile
    ? (isAbsolute(includeFile) ? resolve(includeFile) : resolve(repoReal, includeFile))
    : join(repoReal, '.worktreeinclude');
  check(isInside(repoReal, includePath), 'includeFile escapes repoDir', 400);
  check(checkNoAncestorSymlink(repoReal, includePath), 'includeFile symlink blocked', 400);

  let lst;
  try {
    lst = lstatSync(includePath);
  } catch (err) {
    if (err?.code === 'ENOENT') return { allowed: [], rejected: [] };
    throw Object.assign(new Error('Failed to stat includeFile'), { status: 400 });
  }
  check(!lst.isSymbolicLink(), 'includeFile symlink blocked', 400);
  if (!lst.isFile()) return { allowed: [], rejected: [] };
  check(lst.size <= MAX_INCLUDE_FILE_BYTES, 'includeFile too large', 400);
  const includeReal = realPath(includePath);
  check(isInside(repoReal, includeReal), 'includeFile escapes repoDir', 400);
  const fd = openSync(includeReal, 'r');
  try {
    const st = fstatSync(fd);
    check(st.isFile() && st.size <= MAX_INCLUDE_FILE_BYTES, 'includeFile too large', 400);
    const buf = Buffer.allocUnsafe(MAX_INCLUDE_FILE_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, total);
      if (n <= 0) break;
      total += n;
    }
    check(total <= MAX_INCLUDE_FILE_BYTES, 'includeFile too large', 400);
    return parseWorktreeInclude(buf.subarray(0, total).toString('utf8'));
  } finally {
    closeSync(fd);
  }
}

function resolveProjectedRealpath(targetPath) {
  let cur = resolve(targetPath);
  const tail = [];
  while (true) {
    let lst = null;
    try {
      lst = lstatSync(cur);
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw Object.assign(new Error('Failed to inspect worktreeRoot'), { status: 400 });
      }
    }
    if (lst) {
      let curReal;
      try {
        curReal = realPath(cur);
      } catch {
        throw Object.assign(new Error('Invalid worktreeRoot: broken symlink or inaccessible ancestor'), { status: 400 });
      }
      const st = statSync(curReal);
      check(st.isDirectory(), 'worktreeRoot ancestor is not a directory', 400);
      return tail.length ? join(curReal, ...tail.reverse()) : curReal;
    }
    const parent = dirname(cur);
    if (parent === cur) {
      throw Object.assign(new Error('Invalid worktreeRoot: root does not exist'), { status: 400 });
    }
    tail.push(basename(cur));
    cur = parent;
  }
}

function isNodeModulesName(name) {
  return process.platform === 'win32' ? name.toLowerCase() === 'node_modules' : name === 'node_modules';
}

function findNodeModulesSymlinks(worktreeReal) {
  const found = [];
  const queue = [{ dir: worktreeReal, depth: 0 }];
  let visitedDirs = 0;
  while (queue.length > 0 && visitedDirs < MAX_NM_SCAN_DIRS) {
    const { dir, depth } = queue.shift();
    visitedDirs++;
    let entries;
    try {
      entries = readdirSync(dir);
    } catch {
      continue;
    }
    for (const name of entries) {
      if (name === '.git') continue;
      const full = join(dir, name);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (isNodeModulesName(name)) {
        if (lst.isSymbolicLink()) {
          found.push(full);
        }
        // Never recurse into node_modules (real or symlinked)
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      if (lst.isDirectory() && depth < MAX_NM_SCAN_DEPTH) {
        queue.push({ dir: full, depth: depth + 1 });
      }
    }
  }
  return found;
}

function detachNodeModulesSymlink(dstNm, worktreeReal, unlinkFn = unlinkSync) {
  let lst;
  try {
    lst = lstatSync(dstNm);
  } catch {
    return null;
  }
  if (!lst.isSymbolicLink()) return null;
  let rawTarget = null;
  try {
    rawTarget = readlinkSync(dstNm);
  } catch {
    return null;
  }
  const resolvedTarget = resolve(dirname(dstNm), rawTarget);
  // Only detach directory symlinks/junctions pointing outside the worktree;
  // leave file symlinks and internal links untouched.
  let isDir = true;
  try {
    isDir = statSync(dstNm).isDirectory();
  } catch (err) {
    if (err?.code !== 'ENOENT') return null;
  }
  if (!isDir) return null;

  const targetReal = tryRealpath(resolvedTarget);
  if (isInside(worktreeReal, targetReal, { allowEqual: true })) {
    return null;
  }

  const isWinRelative = process.platform === 'win32' && !win32.isAbsolute(rawTarget);
  const type = process.platform === 'win32' ? (isWinRelative ? 'dir' : 'junction') : 'dir';
  unlinkFn(dstNm);
  return { dstNm, rawTarget, resolvedTarget, type };
}

function detachNodeModulesSymlinks(worktreeReal, { unlinkFn = unlinkSync } = {}) {
  const candidates = findNodeModulesSymlinks(worktreeReal);
  const saved = [];
  try {
    for (const dstNm of candidates) {
      const info = detachNodeModulesSymlink(dstNm, worktreeReal, unlinkFn);
      if (info) saved.push(info);
    }
  } catch (err) {
    restoreNodeModulesSymlinks(saved);
    throw err;
  }
  return saved;
}

function restoreNodeModulesSymlinks(savedList) {
  if (!Array.isArray(savedList) || !savedList.length) return;
  for (const saved of savedList) {
    if (!saved?.rawTarget) continue;
    let alreadyExists = false;
    try {
      lstatSync(saved.dstNm);
      alreadyExists = true;
    } catch {
      alreadyExists = false;
    }
    if (alreadyExists) continue;
    try {
      symlinkSync(saved.rawTarget, saved.dstNm, saved.type);
    } catch {
      if (process.platform === 'win32' && saved.type === 'dir' && saved.resolvedTarget) {
        try {
          if (existsSync(saved.resolvedTarget) && statSync(saved.resolvedTarget).isDirectory()) {
            symlinkSync(saved.resolvedTarget, saved.dstNm, 'junction');
          }
        } catch { /* best-effort rollback */ }
      }
    }
  }
}

function getWorktreeGitDir(worktreeReal, repoReal) {
  const dotGit = join(worktreeReal, '.git');
  let lst;
  try {
    lst = lstatSync(dotGit);
  } catch {
    return null;
  }
  if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 4096) return null;
  const fd = openSync(dotGit, 'r');
  try {
    const buf = Buffer.allocUnsafe(4096);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const firstLine = buf.subarray(0, n).toString('utf8').split(/\r?\n/)[0]?.trim() || '';
    const m = firstLine.match(/^gitdir:\s*(.+)$/i);
    if (!m) return null;
    const candidate = resolve(worktreeReal, m[1].trim());
    const worktreesAdminDir = tryRealpath(join(repoReal, '.git', 'worktrees'));
    const candidateReal = tryRealpath(candidate);
    if (!isInside(worktreesAdminDir, candidateReal)) return null;
    return candidateReal;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

function isWorktreeLockedOnDisk(worktreeReal, repoReal) {
  const gitDir = getWorktreeGitDir(worktreeReal, repoReal);
  if (!gitDir) return false;
  return existsSync(join(gitDir, 'locked'));
}

export async function listWorktrees(repoDir) {
  const resolvedRepo = validateRepoDir(repoDir);
  const { stdout } = await runGit(resolvedRepo, ['worktree', 'list', '--porcelain']);
  return parsePorcelainWorktrees(stdout);
}

export async function createWorktree({
  repoDir,
  taskId,
  baseRef,
  worktreeRoot,
  includeFile,
  shareNodeModules = false
} = {}) {
  const resolvedRepo = validateRepoDir(repoDir);
  const repoReal = realPath(resolvedRepo);
  const id = validateTaskId(taskId);
  const ref = validateBaseRef(baseRef);
  if (worktreeRoot !== undefined && worktreeRoot !== null && worktreeRoot !== '') {
    check(typeof worktreeRoot === 'string' && worktreeRoot.trim() && !worktreeRoot.includes('\0'), 'Invalid worktreeRoot', 400);
  }
  const rootDir = worktreeRoot
    ? resolve(worktreeRoot)
    : resolve(dirname(repoReal), '.agent-worktrees');
  const lexicalWorktreePath = resolve(rootDir, id);

  check(isInside(rootDir, lexicalWorktreePath), 'worktreePath escapes worktreeRoot', 400);
  check(!isInside(repoReal, rootDir, { allowEqual: true }), 'worktreeRoot must be outside repoDir', 400);
  check(!isInside(repoReal, lexicalWorktreePath, { allowEqual: true }), 'worktreePath must be outside repoDir', 400);
  check(!isInside(resolvedRepo, lexicalWorktreePath, { allowEqual: true }), 'worktreePath must be outside repoDir', 400);

  // Resolve realpath of nearest existing ancestor BEFORE mkdirSync so symlink/junction worktreeRoot
  // pointing into repoDir cannot create directories inside the main repository.
  const projectedRootReal = resolveProjectedRealpath(rootDir);
  const projectedWorktreeReal = join(projectedRootReal, id);
  check(!isInside(repoReal, projectedRootReal, { allowEqual: true }), 'worktreeRoot must be outside repoDir', 400);
  check(!isInside(resolvedRepo, projectedRootReal, { allowEqual: true }), 'worktreeRoot must be outside repoDir', 400);
  check(isInside(projectedRootReal, projectedWorktreeReal), 'worktreePath escapes worktreeRoot', 400);
  check(!isInside(repoReal, projectedWorktreeReal, { allowEqual: true }), 'worktreePath must be outside repoDir', 400);

  const parsedInclude = readIncludeFileSafe(repoReal, includeFile);

  mkdirSync(rootDir, { recursive: true });
  const rootReal = realPath(rootDir);
  check(!isInside(repoReal, rootReal, { allowEqual: true }), 'worktreeRoot must be outside repoDir', 400);
  const worktreePath = join(rootReal, id);
  check(isInside(rootReal, worktreePath), 'worktreePath escapes worktreeRoot', 400);
  check(!isInside(repoReal, worktreePath, { allowEqual: true }), 'worktreePath must be outside repoDir', 400);

  let wtExists = false;
  try {
    lstatSync(worktreePath);
    wtExists = true;
  } catch (err) {
    if (err?.code !== 'ENOENT') throw Object.assign(new Error('Failed to stat worktreePath'), { status: 400 });
  }
  check(!wtExists, 'worktreePath already exists', 409);

  const branch = `task/${id}`;
  await runGit(resolvedRepo, ['worktree', 'add', '-b', branch, '--', worktreePath, ref]);

  let savedJunction = null;
  let nodeModulesLinked = false;
  try {
    const copied = [];
    const rejected = [...parsedInclude.rejected];
    const worktreeReal = realPath(worktreePath);
    const state = { count: 0, bytes: 0, dirs: 0 };
    for (const entry of parsedInclude.allowed) {
      copyIncludeEntry({ repoReal, worktreeReal, entry, copied, rejected, state, depth: 0 });
    }

    if (shareNodeModules === true) {
      const srcNm = join(repoReal, 'node_modules');
      const dstNm = join(worktreeReal, 'node_modules');
      let dstExists = false;
      try {
        lstatSync(dstNm);
        dstExists = true;
      } catch {
        dstExists = false;
      }
      if (existsSync(srcNm) && statSync(srcNm).isDirectory() && !dstExists) {
        symlinkSync(srcNm, dstNm, process.platform === 'win32' ? 'junction' : 'dir');
        savedJunction = { dstNm, rawTarget: srcNm, resolvedTarget: srcNm, type: process.platform === 'win32' ? 'junction' : 'dir' };
        nodeModulesLinked = true;
      }
    }

    return {
      taskId: id,
      branch,
      baseRef: ref,
      worktreePath,
      copied,
      rejected,
      nodeModulesLinked
    };
  } catch (err) {
    // Roll back worktree and branch so subsequent retries do not collide.
    if (savedJunction) {
      try { unlinkSync(savedJunction.dstNm); } catch { /* ignore */ }
    }
    try { await runGit(resolvedRepo, ['worktree', 'remove', '--force', '--', worktreePath]); } catch { /* ignore */ }
    try { await runGit(resolvedRepo, ['worktree', 'prune']); } catch { /* ignore */ }
    try { await runGit(resolvedRepo, ['branch', '-D', '--', branch]); } catch { /* ignore */ }
    throw err;
  }
}

function tryRealpath(p) {
  try {
    return realPath(p);
  } catch {
    return resolve(p);
  }
}

export async function removeWorktree({ repoDir, worktreePath, deleteBranch = false, unlinkFn } = {}) {
  const resolvedRepo = validateRepoDir(repoDir);
  const repoReal = realPath(resolvedRepo);
  check(typeof worktreePath === 'string' && worktreePath.trim() && !worktreePath.includes('\0'), 'Invalid worktreePath', 400);
  if (unlinkFn !== undefined) {
    check(typeof unlinkFn === 'function', 'Invalid unlinkFn', 400);
  }
  const resolvedTarget = resolve(worktreePath);
  const targetReal = tryRealpath(resolvedTarget);

  check(
    normForCompare(resolvedTarget) !== normForCompare(resolvedRepo) &&
    normForCompare(targetReal) !== normForCompare(repoReal),
    'Refusing to remove main repository',
    400
  );

  const worktrees = await listWorktrees(resolvedRepo);
  const mainEntry = worktrees[0];
  if (mainEntry) {
    const mainNorm = normForCompare(mainEntry.path);
    const mainRealNorm = normForCompare(tryRealpath(mainEntry.path));
    check(
      normForCompare(resolvedTarget) !== mainNorm && normForCompare(targetReal) !== mainRealNorm,
      'Refusing to remove main repository',
      400
    );
  }

  const targetNorm = normForCompare(resolvedTarget);
  const targetRealNorm = normForCompare(targetReal);
  const match = worktrees.find((w, idx) =>
    idx > 0 && (normForCompare(w.path) === targetNorm || normForCompare(tryRealpath(w.path)) === targetRealNorm)
  );
  check(Boolean(match), 'Target path is not a registered worktree of repoDir', 404);
  check(!match.locked, 'Refusing to remove locked worktree', 409);
  const canonicalWorktreeReal = tryRealpath(match.path);
  check(!isWorktreeLockedOnDisk(canonicalWorktreeReal, repoReal), 'Refusing to remove locked worktree', 409);

  // Detach external node_modules junctions/symlinks first to prevent recursive deletion of source node_modules;
  // double-check lock state immediately after detaching and restore on any failure.
  const savedJunctions = detachNodeModulesSymlinks(canonicalWorktreeReal, unlinkFn ? { unlinkFn } : undefined);
  if (isWorktreeLockedOnDisk(canonicalWorktreeReal, repoReal)) {
    restoreNodeModulesSymlinks(savedJunctions);
    throw Object.assign(new Error('Refusing to remove locked worktree'), { status: 409 });
  }
  try {
    await runGit(resolvedRepo, ['worktree', 'remove', '--force', '--', match.path]);
  } catch (err) {
    restoreNodeModulesSymlinks(savedJunctions);
    if (isWorktreeLockedOnDisk(canonicalWorktreeReal, repoReal) || /\blocked\b/i.test(err?.message || '')) {
      throw Object.assign(new Error('Refusing to remove locked worktree'), { status: 409 });
    }
    throw err;
  }

  let branchDeleted = false;
  const rawBranch = match[RAW_BRANCH] || '';
  if (deleteBranch === true && isTaskBranch(rawBranch)) {
    await runGit(resolvedRepo, ['branch', '-D', '--', rawBranch]);
    branchDeleted = true;
  }

  return {
    removed: true,
    worktreePath: resolvedTarget,
    branch: match.branch || null,
    unlinkedNodeModules: savedJunctions.length > 0,
    unlinkedNodeModulesCount: savedJunctions.length,
    branchDeleted
  };
}
