import { execFile, spawn } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import { isLoopbackHost, publicMcpUrl } from './internal/fs-utils.mjs';
import { redactText } from './redactor.mjs';
import { classifyToolRisk, createTaintTracker, wrapUntrusted } from './taint-guard.mjs';

const PROTOCOL_VERSION = '2024-11-05';
const DEFAULT_CLIENT_INFO = Object.freeze({ name: 'agent-safety-kernel', version: '0.1.0' });
const DEFAULT_TIMEOUT_MS = 15000;
const TOOLS_CACHE_TTL_MS = 300000;
const MAX_LINE_BYTES = 2 * 1024 * 1024;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function resolveClientInfo(serverConfig, fallback = DEFAULT_CLIENT_INFO) {
  const custom = serverConfig?.clientInfo;
  if (custom && typeof custom === 'object' && typeof custom.name === 'string' && custom.name.trim()) {
    return {
      name: custom.name.trim().slice(0, 80),
      version: typeof custom.version === 'string' && custom.version.trim() ? custom.version.trim().slice(0, 32) : '0.1.0'
    };
  }
  return { ...fallback };
}

function validateStreamableHttpUrl(rawUrl, allowRemote = false) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim() || /[\r\n]/.test(rawUrl)) {
    throw Object.assign(new Error('Invalid MCP URL'), { status: 400, code: 'INVALID_MCP_URL' });
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw Object.assign(new Error('Invalid MCP URL'), { status: 400, code: 'INVALID_MCP_URL' });
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) {
    throw Object.assign(new Error('Invalid MCP URL'), { status: 400, code: 'INVALID_MCP_URL' });
  }
  if (!allowRemote && !isLoopbackHost(parsed.hostname)) {
    throw Object.assign(new Error('Remote MCP URL requires allowRemote: true'), { status: 403, code: 'REMOTE_MCP_BLOCKED' });
  }
  return parsed;
}

function collectSecretValues(...objects) {
  const vals = new Set();
  for (const obj of objects) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) continue;
    for (const v of Object.values(obj)) {
      if (typeof v === 'string' && v.trim().length >= 6) vals.add(v.trim());
    }
  }
  return [...vals].sort((a, b) => b.length - a.length);
}

function collectUrlSecrets(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return [];
  const vals = new Set();
  try {
    const u = new URL(rawUrl);
    if (u.search) vals.add(u.search);
    for (const [, v] of u.searchParams.entries()) {
      const trimmed = v.trim();
      if (trimmed.length >= 6) vals.add(trimmed);
    }
    for (const part of u.pathname.split('/')) {
      if (part.length > 24) vals.add(part);
      try {
        const decoded = decodeURIComponent(part);
        if (decoded.length > 24) vals.add(decoded);
      } catch { /* ignore malformed percent-encoding */ }
    }
    vals.add(rawUrl);
  } catch { /* ignore */ }
  return [...vals].sort((a, b) => b.length - a.length);
}

function scrubText(value, envSecrets = []) {
  let text = String(value ?? '');
  for (const secret of envSecrets) {
    if (text.includes(secret)) text = text.split(secret).join('[redacted]');
  }
  return redactText(text);
}

function deepRedact(value, envSecrets = [], depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return scrubText(value, envSecrets);
  if (depth >= 8 || typeof value !== 'object') return undefined;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.slice(0, 200).map(item => deepRedact(item, envSecrets, depth + 1, seen));
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined || UNSAFE_KEYS.has(k)) continue;
      const cleaned = deepRedact(v, envSecrets, depth + 1, seen);
      if (cleaned !== undefined) out[k] = cleaned;
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null || child.killed) return;
  const pid = child.pid;
  try { child.stdin?.end(); } catch { /* ignore */ }
  try { child.kill(); } catch { /* ignore */ }
  if (process.platform === 'win32' && pid) {
    try {
      execFile('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, timeout: 3000 }, () => {});
    } catch { /* ignore */ }
  }
}

function buildChildEnv(extraEnv = {}) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !/^(http|https|all|no)_proxy$/i.test(k))
  );
  env.NO_PROXY = '127.0.0.1,localhost,::1';
  if (extraEnv && typeof extraEnv === 'object' && !Array.isArray(extraEnv)) {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (typeof v === 'string' && !UNSAFE_KEYS.has(k)) env[k] = v;
    }
  }
  return env;
}

function extractResultText(result) {
  if (!result || typeof result !== 'object') return String(result ?? '');
  if (Array.isArray(result.content)) {
    return result.content
      .map(block => (typeof block?.text === 'string' ? block.text : JSON.stringify(block)))
      .join('\n');
  }
  return JSON.stringify(result);
}

export function createStdioMcpClient(serverConfig, options = {}) {
  const timeoutMs = Number.isInteger(serverConfig?.timeoutMs)
    ? Math.min(Math.max(serverConfig.timeoutMs, 1000), 120000)
    : DEFAULT_TIMEOUT_MS;
  const envSecrets = collectSecretValues(serverConfig?.env);
  const clientInfo = resolveClientInfo(options?.clientInfo ? { clientInfo: options.clientInfo } : serverConfig);

  let child = null;
  let buffer = '';
  let nextId = 1;
  let initialized = false;
  let connecting = null;
  const pending = new Map();

  function failAllPending(reason) {
    const err = new Error(scrubText(reason, envSecrets));
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    pending.clear();
  }

  function handleLine(line) {
    const trimmed = line.trim();
    if (!trimmed || trimmed[0] !== '{') return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch { return; }
    if (!msg || typeof msg !== 'object' || msg.id === undefined || msg.id === null) return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    clearTimeout(entry.timer);
    if (msg.error) {
      const errMsg = scrubText(msg.error?.message || JSON.stringify(msg.error), envSecrets);
      const err = new Error(errMsg);
      err.rpcCode = msg.error?.code;
      entry.reject(err);
    } else {
      entry.resolve(msg.result);
    }
  }

  function writeMessage(payload) {
    if (!child || !child.stdin || child.stdin.destroyed || child.exitCode !== null) {
      throw new Error('MCP stdio transport is not connected');
    }
    child.stdin.write(JSON.stringify(payload) + '\n', 'utf8');
  }

  function sendRequest(method, params = {}, customTimeout = timeoutMs) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`MCP request timeout (${method}, ${customTimeout}ms)`));
      }, customTimeout);
      pending.set(id, { resolve, reject, timer });
      try {
        writeMessage({ jsonrpc: '2.0', id, method, params });
      } catch (err) {
        clearTimeout(timer);
        pending.delete(id);
        reject(err);
      }
    });
  }

  function sendNotification(method, params = {}) {
    try {
      writeMessage({ jsonrpc: '2.0', method, params });
    } catch { /* ignore notification write failures */ }
  }

  async function ensureConnected() {
    if (initialized && child && child.exitCode === null) return;
    if (connecting) return connecting;

    connecting = (async () => {
      close();
      const proc = spawn(serverConfig.command, serverConfig.args || [], {
        cwd: serverConfig.cwd || undefined,
        env: buildChildEnv(serverConfig.env),
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe']
      });
      child = proc;
      buffer = '';

      proc.stdout.setEncoding('utf8');
      proc.stdout.on('data', chunk => {
        buffer += chunk;
        if (buffer.length > MAX_LINE_BYTES && !buffer.includes('\n')) {
          buffer = '';
          failAllPending('MCP stdout frame exceeded size limit');
          killProcessTree(proc);
          return;
        }
        let idx;
        while ((idx = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 1);
          handleLine(line);
        }
      });

      proc.stderr.on('data', () => { /* keep stderr drained without leaking logs */ });
      proc.on('error', err => {
        if (child !== proc) return;
        initialized = false;
        child = null;
        failAllPending(`MCP process error: ${err?.message || err}`);
      });
      proc.on('close', code => {
        if (child !== proc) return;
        initialized = false;
        child = null;
        failAllPending(`MCP process exited (${code ?? 'signal'})`);
      });

      try {
        await sendRequest('initialize', {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {},
          clientInfo
        });
        sendNotification('notifications/initialized', {});
        initialized = true;
      } catch (err) {
        if (child === proc) close();
        throw err;
      }
    })().finally(() => {
      connecting = null;
    });

    return connecting;
  }

  async function listTools() {
    await ensureConnected();
    const res = await sendRequest('tools/list', {});
    const tools = Array.isArray(res?.tools) ? res.tools : [];
    return tools.map(t => ({
      name: scrubText(String(t?.name ?? ''), envSecrets),
      description: scrubText(String(t?.description ?? ''), envSecrets).slice(0, 300),
      inputSchema: deepRedact(t?.inputSchema ?? { type: 'object', properties: {} }, envSecrets)
    })).filter(t => t.name);
  }

  async function callTool(name, args = {}) {
    await ensureConnected();
    const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
    const res = await sendRequest('tools/call', { name, arguments: safeArgs });
    return deepRedact(res, envSecrets);
  }

  function close() {
    initialized = false;
    const proc = child;
    child = null;
    buffer = '';
    failAllPending('MCP client closed');
    if (proc) killProcessTree(proc);
  }

  function isConnected() {
    return Boolean(initialized && child && child.exitCode === null);
  }

  return { ensureConnected, listTools, callTool, close, isConnected };
}

const STRIPPED_HTTP_HEADERS = new Set([
  'accept', 'content-type', 'mcp-session-id', 'host', 'content-length', 'connection',
  'transfer-encoding', 'te', 'trailer', 'upgrade', 'keep-alive', 'expect',
  'proxy-authorization', 'proxy-authenticate', '__proto__', 'constructor', 'prototype'
]);

export function createStreamableHttpMcpClient(serverConfig, options = {}) {
  const parsedUrl = validateStreamableHttpUrl(serverConfig?.url, serverConfig?.allowRemote === true);
  const timeoutMs = Number.isInteger(serverConfig?.timeoutMs)
    ? Math.min(Math.max(serverConfig.timeoutMs, 1000), 120000)
    : DEFAULT_TIMEOUT_MS;
  const secrets = [...new Set([...collectSecretValues(serverConfig?.headers), ...collectUrlSecrets(serverConfig?.url)])]
    .sort((a, b) => b.length - a.length);
  const safeUrl = publicMcpUrl(parsedUrl.href);
  const clientInfo = resolveClientInfo(options?.clientInfo ? { clientInfo: options.clientInfo } : serverConfig);
  let sessionId = '';
  let initialized = false;
  let connecting = null;
  let generation = 0;
  let clientAbort = new AbortController();
  let nextId = 1;

  function wrapError(err, fallback = 'MCP HTTP request failed') {
    const msg = scrubText(err?.message || fallback, secrets);
    const wrapped = new Error(safeUrl ? `${msg} (${safeUrl})` : msg);
    if (err?.status !== undefined) wrapped.status = err.status;
    if (err?.rpcCode !== undefined) wrapped.rpcCode = err.rpcCode;
    return wrapped;
  }

  function request(method, payload, { overrideSessionId, useClientSignal = true, customTimeoutMs = timeoutMs } = {}) {
    const url = new URL(parsedUrl.href);
    const transport = url.protocol === 'https:' ? https : http;
    const activeSession = overrideSessionId !== undefined ? overrideSessionId : sessionId;
    const headers = {};
    if (serverConfig.headers && typeof serverConfig.headers === 'object') {
      for (const [k, v] of Object.entries(serverConfig.headers)) {
        const lk = k.toLowerCase();
        if (UNSAFE_KEYS.has(k) || STRIPPED_HTTP_HEADERS.has(lk)) continue;
        headers[k] = v;
      }
    }
    headers.Accept = 'application/json, text/event-stream';
    if (payload) headers['Content-Type'] = 'application/json';
    if (activeSession) headers['Mcp-Session-Id'] = activeSession;
    const timerSignal = AbortSignal.timeout(customTimeoutMs);
    const signal = useClientSignal ? AbortSignal.any([clientAbort.signal, timerSignal]) : timerSignal;
    return new Promise((resolve, reject) => {
      const req = transport.request(url, { method, headers, agent: false, signal }, resolve);
      req.on('error', err => reject(wrapError(err)));
      req.end(payload ? JSON.stringify(payload) : undefined);
    });
  }

  function matchRpcPayload(raw, expectedId) {
    let msg;
    try { msg = JSON.parse(raw); } catch { return { matched: false }; }
    if (!msg || typeof msg !== 'object') return { matched: false };
    if (expectedId !== undefined && msg.id !== expectedId) return { matched: false };
    if (msg.error) {
      const err = new Error(scrubText(msg.error?.message || JSON.stringify(msg.error), secrets));
      err.rpcCode = msg.error?.code;
      return { matched: true, error: err };
    }
    if (Object.hasOwn(msg, 'result')) return { matched: true, value: msg.result };
    return { matched: false };
  }

  async function readResponse(res, expectedId, gen) {
    const receivedSession = res.headers['mcp-session-id'];
    if (gen === generation && typeof receivedSession === 'string' && receivedSession.length <= 512 && !/[\r\n]/.test(receivedSession)) {
      sessionId = receivedSession;
    }
    if (res.statusCode === 404) {
      if (gen === generation) { sessionId = ''; initialized = false; }
    }
    if (res.statusCode === 202) { res.destroy(); return undefined; }
    if ((res.statusCode || 0) < 200 || (res.statusCode || 0) >= 300) {
      res.destroy();
      const err = new Error(`MCP HTTP ${res.statusCode || 0}`);
      err.status = res.statusCode || 0;
      throw wrapError(err);
    }

    const type = String(res.headers['content-type'] || '').toLowerCase();
    const isSse = type.includes('text/event-stream');
    let totalBytes = 0;

    if (isSse) {
      let lineBuf = '';
      let dataLines = [];
      for await (const chunk of res.setEncoding('utf8')) {
        totalBytes += Buffer.byteLength(chunk, 'utf8');
        if (totalBytes > MAX_LINE_BYTES) {
          res.destroy();
          throw wrapError(new Error('MCP HTTP response exceeded size limit'));
        }
        lineBuf += chunk;
        let nl;
        while ((nl = lineBuf.indexOf('\n')) !== -1) {
          const line = lineBuf.slice(0, nl).replace(/\r$/, '');
          lineBuf = lineBuf.slice(nl + 1);
          if (!line) {
            if (dataLines.length) {
              const rawEvent = dataLines.join('\n');
              dataLines = [];
              const hit = matchRpcPayload(rawEvent, expectedId);
              if (hit.matched) {
                res.destroy();
                if (hit.error) throw hit.error;
                return hit.value;
              }
            }
            continue;
          }
          if (line.startsWith(':')) continue;
          if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
        }
      }
      if (lineBuf.startsWith('data:')) dataLines.push(lineBuf.slice(5).trimStart());
      if (dataLines.length) {
        const hit = matchRpcPayload(dataLines.join('\n'), expectedId);
        if (hit.matched) {
          if (hit.error) throw hit.error;
          return hit.value;
        }
      }
      if (expectedId !== undefined) throw wrapError(new Error('MCP HTTP SSE stream ended without matching JSON-RPC result'));
      return undefined;
    }

    let body = '';
    for await (const chunk of res.setEncoding('utf8')) {
      totalBytes += Buffer.byteLength(chunk, 'utf8');
      if (totalBytes > MAX_LINE_BYTES) {
        res.destroy();
        throw wrapError(new Error('MCP HTTP response exceeded size limit'));
      }
      body += chunk;
    }
    if (!body.trim()) {
      if (expectedId !== undefined) throw wrapError(new Error('MCP HTTP response was empty'));
      return undefined;
    }
    const hit = matchRpcPayload(body, expectedId);
    if (hit.matched) {
      if (hit.error) throw hit.error;
      return hit.value;
    }
    if (expectedId !== undefined) throw wrapError(new Error('MCP HTTP response missing matching JSON-RPC result'));
    return undefined;
  }

  async function sendRequest(method, params = {}, gen = generation) {
    const id = nextId++;
    const res = await request('POST', { jsonrpc: '2.0', id, method, params });
    return readResponse(res, id, gen);
  }

  async function sendNotification(method, params = {}, gen = generation) {
    const res = await request('POST', { jsonrpc: '2.0', method, params });
    await readResponse(res, undefined, gen);
  }

  async function ensureConnected() {
    if (initialized) return;
    if (connecting) return connecting;
    if (clientAbort.signal.aborted) clientAbort = new AbortController();
    const gen = generation;
    connecting = (async () => {
      await sendRequest('initialize', {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {},
        clientInfo
      }, gen);
      if (gen !== generation) throw wrapError(new Error('MCP client closed'));
      await sendNotification('notifications/initialized', {}, gen);
      if (gen !== generation) throw wrapError(new Error('MCP client closed'));
      initialized = true;
    })().finally(() => {
      connecting = null;
    });
    return connecting;
  }

  async function listTools() {
    await ensureConnected();
    const res = await sendRequest('tools/list', {});
    return (Array.isArray(res?.tools) ? res.tools : []).map(t => ({
      name: scrubText(String(t?.name ?? ''), secrets),
      description: scrubText(String(t?.description ?? ''), secrets).slice(0, 300),
      inputSchema: deepRedact(t?.inputSchema ?? { type: 'object', properties: {} }, secrets)
    })).filter(t => t.name);
  }

  async function callTool(name, args = {}) {
    await ensureConnected();
    const res = await sendRequest('tools/call', { name, arguments: args && typeof args === 'object' && !Array.isArray(args) ? args : {} });
    return deepRedact(res, secrets);
  }

  async function close() {
    generation++;
    const hadSession = sessionId;
    sessionId = '';
    initialized = false;
    clientAbort.abort();
    clientAbort = new AbortController();
    if (!hadSession) return;
    try {
      const res = await request('DELETE', undefined, {
        overrideSessionId: hadSession,
        useClientSignal: false,
        customTimeoutMs: Math.min(timeoutMs, 3000)
      });
      res.destroy();
    } catch { /* best effort */ }
  }

  return { ensureConnected, listTools, callTool, close, isConnected: () => initialized };
}

function serverSignature(srv) {
  return JSON.stringify({
    transport: srv.transport || 'stdio',
    command: srv.command,
    args: srv.args || [],
    cwd: srv.cwd || '',
    timeoutMs: srv.timeoutMs || DEFAULT_TIMEOUT_MS,
    env: srv.env || {},
    url: srv.url || '',
    allowRemote: srv.allowRemote === true,
    headers: srv.headers || {},
    clientInfo: srv.clientInfo || null
  });
}

export function createMcpRegistry({ getServers, breaker, clientInfo, riskClassifier } = {}) {
  const entries = new Map();
  const defaultTrackers = new Map();

  function resolveTaintTracker(taintTracker, sessionId) {
    if (taintTracker && typeof taintTracker.checkAction === 'function' && typeof taintTracker.markTainted === 'function') {
      return taintTracker;
    }
    const key = (typeof sessionId === 'string' && sessionId.trim()) ? sessionId.trim() : '__default__';
    let tracker = defaultTrackers.get(key);
    if (!tracker) {
      tracker = createTaintTracker({ riskClassifier });
      defaultTrackers.set(key, tracker);
    }
    return tracker;
  }

  function readServers() {
    const list = typeof getServers === 'function' ? getServers() : [];
    return Array.isArray(list) ? list : [];
  }

  function getOrCreateEntry(srv) {
    const sig = serverSignature(srv);
    const existing = entries.get(srv.id);
    if (existing && existing.sig === sig) return existing;
    if (existing) existing.client.close();
    const clientOpts = clientInfo ? { clientInfo } : undefined;
    const client = srv.transport === 'streamable-http'
      ? createStreamableHttpMcpClient(srv, clientOpts)
      : createStdioMcpClient(srv, clientOpts);
    const entry = { sig, client, toolsCache: null, toolsCachedAt: 0 };
    entries.set(srv.id, entry);
    return entry;
  }

  function getOrCreateClient(srv) {
    return getOrCreateEntry(srv).client;
  }

  function pruneRemoved(servers) {
    const activeIds = new Set(servers.filter(s => s.enabled).map(s => s.id));
    for (const [id, entry] of entries.entries()) {
      if (!activeIds.has(id)) {
        entry.client.close();
        entries.delete(id);
      }
    }
  }

  function isToolAllowed(srv, toolName) {
    if (!Array.isArray(srv.allowedTools) || srv.allowedTools.length === 0) return false;
    return srv.allowedTools.includes('*') || srv.allowedTools.includes(toolName);
  }

  function listServers() {
    const servers = readServers();
    pruneRemoved(servers);
    return servers.map(s => ({
      id: s.id,
      label: s.label || s.id,
      transport: s.transport || 'stdio',
      enabled: s.enabled === true,
      readOnly: s.readOnly !== false,
      untrusted: s.untrusted === true,
      allowedTools: Array.isArray(s.allowedTools) ? [...s.allowedTools] : [],
      connected: Boolean(entries.get(s.id)?.client.isConnected())
    }));
  }

  async function listTools(serverId, { taintTracker, sessionId, forceRefresh = false } = {}) {
    const activeTracker = resolveTaintTracker(taintTracker, sessionId);
    const servers = readServers();
    pruneRemoved(servers);
    const targets = servers.filter(s => s.enabled === true && (!serverId || s.id === serverId));
    const tools = [];
    const errors = [];

    for (const srv of targets) {
      const breakerKey = `mcp:${srv.id}`;
      const gate = breaker?.canAttempt?.(breakerKey);
      if (gate && !gate.allowed) {
        errors.push({
          serverId: srv.id,
          code: 'CIRCUIT_OPEN',
          message: `MCP server ${srv.id} in cooldown (${Math.ceil((gate.cooldownRemainingMs || 0) / 1000)}s remaining)`
        });
        continue;
      }
      let entry;
      try {
        entry = getOrCreateEntry(srv);
      } catch (err) {
        errors.push({
          serverId: srv.id,
          code: err?.code || 'MCP_LIST_FAILED',
          message: redactText(err?.message || 'Failed to initialize MCP client')
        });
        continue;
      }
      try {
        const cacheValid = !forceRefresh
          && Array.isArray(entry.toolsCache)
          && entry.client.isConnected()
          && (Date.now() - entry.toolsCachedAt) < TOOLS_CACHE_TTL_MS;
        let discovered;
        if (cacheValid) {
          discovered = entry.toolsCache;
        } else {
          discovered = await entry.client.listTools();
          entry.toolsCache = discovered;
          entry.toolsCachedAt = Date.now();
        }
        breaker?.recordSuccess?.(breakerKey, breakerKey, gate);
        if (srv.untrusted === true && discovered.length > 0) {
          activeTracker.markTainted(`mcp:${srv.id}/tools_list`);
        }
        for (const tool of discovered) {
          if (!isToolAllowed(srv, tool.name)) continue;
          const riskLevel = classifyToolRisk(tool.name, srv, { riskClassifier });
          if (srv.readOnly !== false && riskLevel !== 'READ_ONLY') continue;
          const descEnvelope = srv.untrusted === true
            ? wrapUntrusted(tool.description, `mcp:${srv.id}/tools_list:${tool.name}`)
            : null;
          tools.push({
            serverId: srv.id,
            name: tool.name,
            description: descEnvelope ? descEnvelope.content : tool.description,
            inputSchema: tool.inputSchema,
            riskLevel,
            untrusted: srv.untrusted === true,
            ...(descEnvelope ? { untrustedEnvelope: descEnvelope } : {})
          });
        }
      } catch (err) {
        entry.toolsCache = null;
        entry.toolsCachedAt = 0;
        breaker?.recordFailure?.(breakerKey, breakerKey, err?.message || 'mcp_list_failed', gate);
        errors.push({
          serverId: srv.id,
          code: 'MCP_LIST_FAILED',
          message: redactText(err?.message || 'Failed to list MCP tools')
        });
      }
    }

    return { servers: listServers(), tools, errors };
  }

  async function callTool(serverId, toolName, args = {}, { taintTracker, sessionId } = {}) {
    const activeTracker = resolveTaintTracker(taintTracker, sessionId);
    const servers = readServers();
    pruneRemoved(servers);
    const srv = servers.find(s => s.id === serverId);
    if (!srv) {
      return {
        ok: false,
        status: 404,
        code: 'MCP_SERVER_NOT_FOUND',
        message: `MCP server not found: ${redactText(String(serverId ?? ''))}`,
        hint: 'Check configured MCP serverId values.'
      };
    }
    if (srv.enabled !== true) {
      return {
        ok: false,
        status: 403,
        code: 'MCP_SERVER_DISABLED',
        message: `MCP server ${srv.id} is disabled`,
        hint: 'Enable this MCP server in configuration before calling tools.'
      };
    }
    const cleanTool = String(toolName ?? '').trim();
    if (!cleanTool) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_TOOL_NAME',
        message: 'Missing valid toolName',
        hint: 'Pass a non-empty string toolName.'
      };
    }
    if (!isToolAllowed(srv, cleanTool)) {
      return {
        ok: false,
        status: 403,
        code: 'MCP_TOOL_NOT_ALLOWED',
        serverId: srv.id,
        toolName: cleanTool,
        message: `Tool ${cleanTool} is not in ${srv.id}.allowedTools`,
        hint: 'Only whitelisted tools may be called.'
      };
    }

    const riskLevel = classifyToolRisk(cleanTool, srv, { riskClassifier });
    if (srv.readOnly !== false && riskLevel !== 'READ_ONLY') {
      return {
        ok: false,
        status: 403,
        code: 'MCP_READONLY_BLOCKED',
        serverId: srv.id,
        toolName: cleanTool,
        riskLevel,
        message: `MCP server ${srv.id} is read-only; blocked ${cleanTool} (${riskLevel})`,
        hint: 'Read-only MCP servers only permit READ_ONLY tools.'
      };
    }

    const decision = activeTracker.checkAction(cleanTool, riskLevel);
    if (!decision.allowed) {
      return {
        ok: false,
        status: 403,
        serverId: srv.id,
        ...decision,
        message: `Session is tainted; blocked ${cleanTool} (${riskLevel})`
      };
    }

    const breakerKey = `mcp:${srv.id}`;
    const gate = breaker?.canAttempt?.(breakerKey);
    if (gate && !gate.allowed) {
      return {
        ok: false,
        status: 503,
        code: 'CIRCUIT_OPEN',
        serverId: srv.id,
        toolName: cleanTool,
        message: `MCP server ${srv.id} is in cooldown`,
        hint: `Retry after approximately ${Math.ceil((gate.cooldownRemainingMs || 0) / 1000)}s.`
      };
    }

    const startedAt = Date.now();
    try {
      const client = getOrCreateClient(srv);
      const rawResult = await client.callTool(cleanTool, args);
      breaker?.recordSuccess?.(breakerKey, breakerKey, gate);
      const latencyMs = Date.now() - startedAt;
      const isError = rawResult?.isError === true;

      let untrustedEnvelope = null;
      if (srv.untrusted === true) {
        const source = `mcp:${srv.id}/${cleanTool}`;
        activeTracker.markTainted(source);
        untrustedEnvelope = wrapUntrusted(extractResultText(rawResult), source);
      }

      return {
        ok: !isError,
        status: isError ? 502 : 200,
        serverId: srv.id,
        toolName: cleanTool,
        riskLevel,
        latencyMs,
        tainted: srv.untrusted === true || Boolean(activeTracker.isTainted()),
        result: rawResult,
        ...(untrustedEnvelope ? { untrustedEnvelope } : {})
      };
    } catch (err) {
      breaker?.recordFailure?.(breakerKey, breakerKey, err?.message || 'mcp_call_failed', gate);
      return {
        ok: false,
        status: err?.status || 502,
        code: err?.code || 'MCP_CALL_FAILED',
        serverId: srv.id,
        toolName: cleanTool,
        riskLevel,
        latencyMs: Date.now() - startedAt,
        message: redactText(err?.message || 'MCP tool call failed'),
        hint: 'Check MCP server arguments and transport health.'
      };
    }
  }

  function closeAll() {
    for (const entry of entries.values()) entry.client.close();
    entries.clear();
  }

  return { listServers, listTools, callTool, resolveTaintTracker, closeAll };
}
