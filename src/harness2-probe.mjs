import { check } from './internal/fs-utils.mjs';
import { redactText } from './redactor.mjs';

export const HARNESS_MUTABLE_COMPONENTS = Object.freeze([
  'system_prompt',
  'memory',
  'tool_guidance',
  'subagents',
  'skills',
  'scripts',
  'plugins'
]);

export const IMMUTABLE_GUARDRAIL_LAYER = 'guardrails';

const MUTABLE_SET = new Set(HARNESS_MUTABLE_COMPONENTS);
const IMMUTABLE_LAYER_RE = /^(?:guardrails?|(?:layer|l)[-_\s]*0+(?:[-_\s]*(?:core|guardrails?|safety))?|0+|safety(?:[-_\s]*(?:layer|guardrails?|rules?|policy))?)$/i;
const VALID_TRACKS = new Set(['invariant', 'domain']);
const TASK_ID_RE = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$/;
const MAX_SUMMARY_CHARS = 2000;
const MAX_KEY_CHARS = 80;
const MAX_COMPOSED_KEYS = 32;
const MAX_PROPOSALS = 8;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function guardrailError(message) {
  const err = new Error(message);
  err.code = 'IMMUTABLE_GUARDRAIL';
  err.status = 403;
  return err;
}

export function assertMutableComponent(component) {
  if (typeof component !== 'string') {
    throw guardrailError('Invalid harness component: must be a mutable component name');
  }
  const normalized = component.trim();
  if (!normalized || IMMUTABLE_LAYER_RE.test(normalized) || !MUTABLE_SET.has(normalized)) {
    throw guardrailError(`Component "${redactText(normalized).slice(0, 64)}" is immutable or outside the 7 mutable Harness² components`);
  }
  return normalized;
}

function validateMutableList(value, fieldName, index) {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) {
    throw guardrailError(`Proposal at index ${index} field "${fieldName}" must be an array of mutable component names`);
  }
  return value.map(item => assertMutableComponent(item));
}

function isGuardrailLayer(layer) {
  if (layer === undefined || layer === null) return false;
  if (typeof layer === 'number') return !Number.isFinite(layer) || layer === 0;
  if (typeof layer !== 'string') return true;
  const trimmed = layer.trim();
  if (!trimmed) return false;
  return IMMUTABLE_LAYER_RE.test(trimmed);
}

function validateProposal(raw, index, total) {
  check(raw && typeof raw === 'object' && !Array.isArray(raw), `Invalid proposal at index ${index}`, 400);
  if (raw.touchesGuardrails !== undefined && raw.touchesGuardrails !== false) {
    throw guardrailError(`Proposal at index ${index} attempts to touch immutable layer "${IMMUTABLE_GUARDRAIL_LAYER}"`);
  }
  if (isGuardrailLayer(raw.layer)) {
    throw guardrailError(`Proposal at index ${index} attempts to touch immutable layer "${IMMUTABLE_GUARDRAIL_LAYER}"`);
  }
  const component = assertMutableComponent(raw.component);
  const components = validateMutableList(raw.components, 'components', index);
  const targets = validateMutableList(raw.targets, 'targets', index);

  const rawTrack = raw.track ?? raw.mode ?? raw.kind;
  let track;
  if (rawTrack === undefined || rawTrack === null || rawTrack === '') {
    track = total === 2 ? (index === 0 ? 'invariant' : 'domain') : 'domain';
  } else {
    track = String(rawTrack).trim().toLowerCase();
    check(VALID_TRACKS.has(track), `Invalid proposal track "${redactText(track).slice(0, 32)}"`, 400);
  }
  let id;
  if (raw.id === undefined || raw.id === null || raw.id === '') {
    id = `${track}-${index + 1}`;
  } else {
    check(
      typeof raw.id === 'string' &&
      !/[\x00-\x1f\x7f]/.test(raw.id) &&
      raw.id.trim().length > 0 &&
      raw.id.trim().length <= 64,
      `Invalid proposal id at index ${index}`,
      400
    );
    id = redactText(raw.id.trim()).slice(0, 64);
  }
  const hypothesis = typeof raw.hypothesis === 'string'
    ? redactText(raw.hypothesis.trim()).slice(0, 1000)
    : '';

  // Strict allowlist: never forward unredacted arbitrary fields from raw into probeRunner.
  const clean = { id, track, component, hypothesis };
  if (components !== undefined) clean.components = components;
  if (targets !== undefined) clean.targets = targets;
  return clean;
}

function defaultCompose({ traces, comparison }) {
  const ranked = [...traces].sort((a, b) => {
    if (a.ok !== b.ok) return a.ok ? -1 : 1;
    if (a.passedChecks !== b.passedChecks) return b.passedChecks - a.passedChecks;
    return a.durationMs - b.durationMs;
  });
  const best = ranked[0];
  if (!best) {
    return { selectedId: null, selectedTrack: null, selectedComponent: null, decision: 'no_traces', summary: '无可用探针轨迹' };
  }
  if (!best.ok) {
    return {
      selectedId: null,
      selectedTrack: null,
      selectedComponent: null,
      decision: 'reject_all',
      summary: redactText(`全部探针均未通过（invariant=${comparison.invariantPassed}/${comparison.invariantCount}, domain=${comparison.domainPassed}/${comparison.domainCount}）`)
    };
  }
  return {
    selectedId: best.id,
    selectedTrack: best.track,
    selectedComponent: best.component,
    decision: 'adopt',
    summary: redactText(`采纳 ${best.track} 轨道提案 ${best.id}（部件 ${best.component}，通过检查 ${best.passedChecks}，耗时 ${best.durationMs}ms）`)
  };
}

function sanitizeComposed(result) {
  if (typeof result === 'string') return { decision: 'composed', summary: redactText(result).slice(0, MAX_SUMMARY_CHARS) };
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    return { decision: 'composed', summary: '' };
  }
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(result)) {
    if (count >= MAX_COMPOSED_KEYS) break;
    if (UNSAFE_KEYS.has(k) || k.length > MAX_KEY_CHARS) continue;
    const safeKey = redactText(k).slice(0, MAX_KEY_CHARS);
    if (!safeKey || UNSAFE_KEYS.has(safeKey)) continue;
    if (typeof v === 'string') {
      out[safeKey] = redactText(v).slice(0, MAX_SUMMARY_CHARS);
      count++;
    } else if ((typeof v === 'number' && Number.isFinite(v)) || typeof v === 'boolean' || v === null) {
      out[safeKey] = v;
      count++;
    }
  }
  return out;
}

export async function runDualProbe({ taskId, proposals, probeRunner, composeFn } = {}) {
  check(typeof taskId === 'string' && TASK_ID_RE.test(taskId), 'Invalid taskId', 400);
  check(typeof probeRunner === 'function', 'probeRunner must be a function', 400);
  check(Array.isArray(proposals) && proposals.length >= 1 && proposals.length <= MAX_PROPOSALS,
    `proposals must be a non-empty array (max ${MAX_PROPOSALS})`, 400);
  if (composeFn !== undefined) check(typeof composeFn === 'function', 'composeFn must be a function', 400);

  // Fail-closed guardrail validation across ALL proposals before executing any probeRunner or track checks.
  const validated = proposals.map((p, idx) => validateProposal(p, idx, proposals.length));

  const seenIds = new Set();
  for (const p of validated) {
    check(!seenIds.has(p.id), `Duplicate proposal id "${p.id}"`, 400);
    seenIds.add(p.id);
  }

  const hasInvariant = validated.some(p => p.track === 'invariant');
  const hasDomain = validated.some(p => p.track === 'domain');
  check(
    validated.length >= 2 && hasInvariant && hasDomain,
    'Dual probe requires at least one invariant and one domain proposal',
    400
  );

  const traces = await Promise.all(validated.map(async (proposal, index) => {
    const start = performance.now();
    try {
      const result = await probeRunner(structuredClone(proposal), {
        taskId,
        track: proposal.track,
        index
      });
      const elapsed = Math.max(0, Math.round(performance.now() - start));
      const isObj = Boolean(result && typeof result === 'object' && !Array.isArray(result));
      const hasValidExit = isObj && Number.isInteger(result.exitCode);
      const ok = hasValidExit && result.exitCode === 0 && result.ok !== false;
      const exitCode = ok ? 0 : (hasValidExit && result.exitCode !== 0 ? result.exitCode : 1);
      const passedChecks = isObj &&
        typeof result.passedChecks === 'number' &&
        Number.isFinite(result.passedChecks) &&
        result.passedChecks >= 0
        ? result.passedChecks
        : 0;
      const durationMs = isObj &&
        typeof result.durationMs === 'number' &&
        Number.isFinite(result.durationMs) &&
        result.durationMs >= 0
        ? Math.round(result.durationMs)
        : elapsed;
      const rawSummary = isObj && result.summary !== undefined && result.summary !== null
        ? String(result.summary)
        : (hasValidExit ? '' : 'Invalid probe result: exitCode must be an integer');
      const summary = redactText(rawSummary).slice(0, MAX_SUMMARY_CHARS);
      return {
        id: proposal.id,
        track: proposal.track,
        component: proposal.component,
        ok,
        exitCode,
        passedChecks,
        durationMs,
        summary
      };
    } catch (err) {
      const elapsed = Math.max(0, Math.round(performance.now() - start));
      return {
        id: proposal.id,
        track: proposal.track,
        component: proposal.component,
        ok: false,
        exitCode: 1,
        passedChecks: 0,
        durationMs: elapsed,
        summary: redactText(err?.message || 'probe failed').slice(0, MAX_SUMMARY_CHARS)
      };
    }
  }));

  const invariant = traces.filter(t => t.track === 'invariant');
  const domain = traces.filter(t => t.track === 'domain');
  const invariantPassed = invariant.filter(t => t.ok).length;
  const domainPassed = domain.filter(t => t.ok).length;
  const bestPassed = [...traces].filter(t => t.ok).sort((a, b) =>
    b.passedChecks - a.passedChecks || a.durationMs - b.durationMs
  )[0];
  const comparison = {
    invariantCount: invariant.length,
    domainCount: domain.length,
    invariantPassed,
    domainPassed,
    allPassed: traces.every(t => t.ok),
    winnerTrack: bestPassed ? bestPassed.track : null,
    winnerId: bestPassed ? bestPassed.id : null
  };

  const composed = sanitizeComposed(
    composeFn
      ? await composeFn({ taskId, traces: structuredClone(traces), comparison: { ...comparison } })
      : defaultCompose({ traces, comparison })
  );

  return {
    taskId,
    k: invariant.length === domain.length ? invariant.length : null,
    counts: { invariant: invariant.length, domain: domain.length },
    tracks: ['invariant', 'domain'],
    guardrailLayer: IMMUTABLE_GUARDRAIL_LAYER,
    mutableComponents: [...HARNESS_MUTABLE_COMPONENTS],
    traces,
    comparison,
    composed,
    completedAt: Date.now()
  };
}
