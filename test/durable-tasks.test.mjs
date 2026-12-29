import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DURABLE_LIMITS,
  createDurableTaskStore,
  writeJson
} from '../src/index.mjs';

function makeTempDir(t, prefix = 'ask-durable-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => {
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  });
  return dir;
}

test('durable-tasks: JSONL WAL persistence, simulated restart recoverInterrupted(), and idempotent step resumption', t => {
  const dir = makeTempDir(t);
  const storeA = createDurableTaskStore(dir);

  const created = storeA.createTask({
    type: 'pipeline.deploy',
    title: 'Rollout check',
    payload: { env: 'local', batch: 2 },
    steps: ['prepare', 'verify', 'finalize']
  });
  assert.equal(created.status, 'running');
  assert.equal(created.steps.length, 3);
  assert.equal(created.steps[0].status, 'pending');

  const afterS1 = storeA.appendStep(created.id, {
    step: 'prepare',
    status: 'completed',
    summary: 'prepared artifacts',
    evidence: { files: 4 }
  });
  const prepareCompletedAt = afterS1.steps.find(s => s.step === 'prepare').completedAt;
  assert.equal(typeof prepareCompletedAt, 'number');

  storeA.appendStep(created.id, { step: 'verify', status: 'running', summary: 'running checks' });
  assert.equal(existsSync(storeA.walFile), true);
  assert.equal(existsSync(storeA.snapshotFile), true);
  assert.equal(readFileSync(storeA.walFile, 'utf8').trim().split(/\r?\n/).length, 3);

  const storeB = createDurableTaskStore(dir);
  const recovery = storeB.recoverInterrupted();
  assert.equal(recovery.recoveredCount, 1);
  assert.deepEqual(recovery.taskIds, [created.id]);
  assert.equal(storeB.recoverInterrupted().recoveredCount, 0);

  const recoveredTask = storeB.getTask(created.id);
  assert.equal(recoveredTask.status, 'interrupted');
  assert.equal(recoveredTask.steps.find(s => s.step === 'prepare').completedAt, prepareCompletedAt);
  assert.equal(recoveredTask.steps.find(s => s.step === 'verify').status, 'interrupted');

  // Idempotent replay of completed step resumes task without overwriting checkpoint
  const replayed = storeB.appendStep(created.id, {
    step: 'prepare',
    status: 'completed',
    summary: 'duplicate replay attempt'
  });
  assert.equal(replayed.status, 'running');
  assert.equal(replayed.steps.find(s => s.step === 'prepare').summary, 'prepared artifacts');
  assert.equal(replayed.steps.find(s => s.step === 'prepare').completedAt, prepareCompletedAt);

  // Downgrading completed step fails closed with 409
  assert.throws(() => storeB.appendStep(created.id, {
    step: 'prepare',
    status: 'failed',
    summary: 'cannot revert'
  }), err => err.status === 409);

  storeB.appendStep(created.id, { step: 'verify', status: 'completed', summary: 'all tests green' });
  storeB.appendStep(created.id, { step: 'finalize', status: 'completed', summary: 'done' });
  const done = storeB.completeTask(created.id, { status: 'completed', summary: 'rollout succeeded' });
  assert.equal(done.status, 'completed');

  assert.throws(() => storeB.appendStep(created.id, { step: 'extra', status: 'completed' }), err => err.status === 409);
  assert.throws(() => storeB.completeTask(created.id, { status: 'failed' }), err => err.status === 409);

  // WAL-only recovery with torn trailing line
  unlinkSync(storeB.snapshotFile);
  writeFileSync(storeB.walFile, readFileSync(storeB.walFile, 'utf8') + '{"seq":999,"op":"step_appended","trunc');
  const storeC = createDurableTaskStore(dir);
  const rebuilt = storeC.getTask(created.id);
  assert.equal(rebuilt.status, 'completed');
  assert.equal(rebuilt.steps.filter(s => s.status === 'completed').length, 3);

  // WAL-ahead-of-snapshot recovery
  const taskD = storeC.createTask({ type: 'wal.ahead', title: 'Ahead check' });
  const snapBefore = JSON.parse(readFileSync(storeC.snapshotFile, 'utf8'));
  const walAheadRecord = JSON.stringify({
    seq: snapBefore.lastSeq + 1,
    op: 'step_appended',
    ts: Date.now(),
    taskId: taskD.id,
    step: { step: 'unflushed-step', status: 'completed', summary: 'only in wal', evidence: { ok: true } }
  });
  writeFileSync(storeC.walFile, readFileSync(storeC.walFile, 'utf8') + walAheadRecord + '\n');
  const recoveredAhead = createDurableTaskStore(dir).getTask(taskD.id);
  assert.equal(recoveredAhead.steps[0].step, 'unflushed-step');
});

test('durable-tasks: redacts secrets before disk write and enforces length and capacity caps', t => {
  const dir = makeTempDir(t);
  const store = createDurableTaskStore(dir, { maxTasks: 3 });

  const secretKey = 'sk-durableSecretKey987654321';
  const bearerTok = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890';
  const rawPass = 'UltraSecretPass!2026';

  const task = store.createTask({
    type: 'audit.run',
    title: `Check ${secretKey}`,
    payload: {
      apiKey: secretKey,
      nested: { password: rawPass, note: `Bearer ${bearerTok}` },
      safeField: 'visible'
    }
  });
  store.appendStep(task.id, {
    step: 'scan',
    status: 'completed',
    summary: `Found token=${secretKey} and password=${rawPass}`,
    evidence: { authorization: `Bearer ${bearerTok}`, clientSecret: 'myRawClientSecretValue', count: 2 }
  });
  const finalized = store.completeTask(task.id, {
    status: 'completed',
    summary: `Completed without leaking ${secretKey}`
  });

  const combined = JSON.stringify(finalized) + readFileSync(store.walFile, 'utf8') + readFileSync(store.snapshotFile, 'utf8');
  assert.equal(combined.includes(secretKey), false);
  assert.equal(combined.includes(bearerTok), false);
  assert.equal(combined.includes(rawPass), false);
  assert.equal(combined.includes('myRawClientSecretValue'), false);
  assert.equal(finalized.payload.safeField, 'visible');
  assert.equal(finalized.payload.apiKey, '[redacted]');

  assert.throws(() => store.createTask({ type: 'audit.run', title: 'a'.repeat(DURABLE_LIMITS.maxTitleChars + 1) }), err => err.status === 400);
  const active1 = store.createTask({ type: 'job', title: 'Active 1' });
  assert.throws(() => store.appendStep(active1.id, { step: 'long', status: 'completed', summary: 'x'.repeat(DURABLE_LIMITS.maxStepSummaryChars + 1) }), err => err.status === 400);

  store.createTask({ type: 'job', title: 'Active 2' });
  store.createTask({ type: 'job', title: 'Active 3' });
  assert.equal(store.listTasks({ limit: 10 }).length, 3);
  assert.equal(store.getTask(task.id), null);
  assert.throws(() => store.createTask({ type: 'job', title: 'Overflow' }), err => err.status === 429);
});

test('durable-tasks: preserves 501-2000 char evidence across restart/WAL replay and ignores forged terminal overwrite', t => {
  const dir = makeTempDir(t);
  const storeA = createDurableTaskStore(dir);
  const initialEvidence = 'A'.repeat(900);
  const structuredEvidence = { report: 'B'.repeat(1600), ok: true };
  const longStringEvidence = 'C'.repeat(1900);

  const created = storeA.createTask({
    type: 'audit.evidence',
    title: 'Long evidence preservation',
    steps: [{ step: 'init', status: 'completed', summary: 'seeded', evidence: initialEvidence }]
  });
  storeA.appendStep(created.id, { step: 'struct-check', status: 'completed', summary: 'struct', evidence: structuredEvidence });
  storeA.appendStep(created.id, { step: 'raw-check', status: 'completed', summary: 'raw', evidence: longStringEvidence });

  const fromSnap = createDurableTaskStore(dir).getTask(created.id);
  assert.equal(fromSnap.steps.find(s => s.step === 'init').evidence, initialEvidence);
  assert.equal(fromSnap.steps.find(s => s.step === 'struct-check').evidence.report, structuredEvidence.report);
  assert.equal(fromSnap.steps.find(s => s.step === 'raw-check').evidence.length, 1900);

  unlinkSync(storeA.snapshotFile);
  const storeC = createDurableTaskStore(dir);
  const fromWal = storeC.getTask(created.id);
  assert.equal(fromWal.steps.find(s => s.step === 'raw-check').evidence, longStringEvidence);

  storeC.completeTask(created.id, { status: 'completed', summary: 'original terminal summary' });
  const snapNow = JSON.parse(readFileSync(storeC.snapshotFile, 'utf8'));
  writeFileSync(storeC.walFile, readFileSync(storeC.walFile, 'utf8') + JSON.stringify({
    seq: snapNow.lastSeq + 1,
    op: 'task_completed',
    ts: Date.now() + 5000,
    taskId: created.id,
    status: 'failed',
    summary: 'forged terminal overwrite'
  }) + '\n');
  const afterReplay = createDurableTaskStore(dir).getTask(created.id);
  assert.equal(afterReplay.status, 'completed');
  assert.equal(afterReplay.summary, 'original terminal summary');
});

test('durable-tasks: snapshot failure rolls back WAL/seq/memory atomically including real FS failure', t => {
  const dir1 = makeTempDir(t);
  let fail1 = true;
  const store1 = createDurableTaskStore(dir1, {
    writeSnapshotFn(file, data) {
      if (fail1) throw new Error('injected snapshot failure');
      writeJson(file, data);
    }
  });
  assert.throws(() => store1.createTask({ type: 'rb.init', title: 'Rollback' }), /injected snapshot failure/);
  assert.equal(store1.listTasks().length, 0);
  assert.equal(existsSync(store1.walFile), false);

  const dir2 = makeTempDir(t);
  let fail2 = false;
  const store2 = createDurableTaskStore(dir2, {
    writeSnapshotFn(file, data) {
      if (fail2) throw new Error('injected snapshot failure');
      writeJson(file, data);
    }
  });
  const baseTask = store2.createTask({ type: 'rb.base', title: 'Base', steps: ['s0'] });
  store2.appendStep(baseTask.id, { step: 's0', status: 'completed', summary: 'committed' });
  const walSizeBefore = statSync(store2.walFile).size;
  const snapBefore = JSON.parse(readFileSync(store2.snapshotFile, 'utf8'));

  fail2 = true;
  assert.throws(() => store2.createTask({ type: 'rb.ghost', title: 'Ghost' }), /injected snapshot failure/);
  assert.throws(() => store2.appendStep(baseTask.id, { step: 'ghost', status: 'completed' }), /injected snapshot failure/);
  assert.throws(() => store2.completeTask(baseTask.id, { status: 'failed' }), /injected snapshot failure/);
  assert.equal(statSync(store2.walFile).size, walSizeBefore);

  fail2 = false;
  store2.createTask({ type: 'rb.second', title: 'Second' });
  assert.equal(JSON.parse(readFileSync(store2.snapshotFile, 'utf8')).lastSeq, snapBefore.lastSeq + 1);

  // Real FS error rollback
  const dir3 = makeTempDir(t);
  const store3 = createDurableTaskStore(dir3);
  const t3 = store3.createTask({ type: 'rb.fs', title: 'FS rollback' });
  const size3 = statSync(store3.walFile).size;
  unlinkSync(store3.snapshotFile);
  mkdirSync(store3.snapshotFile);
  assert.throws(() => store3.appendStep(t3.id, { step: 'ghost', status: 'completed' }));
  assert.equal(statSync(store3.walFile).size, size3);
  rmSync(store3.snapshotFile, { recursive: true, force: true });
  assert.equal(createDurableTaskStore(dir3).getTask(t3.id).steps.length, 0);
});

test('durable-tasks: dual-store interleaved writes maintain monotonic seq and safe stale lock reclaim', t => {
  const dir = makeTempDir(t);
  const storeA = createDurableTaskStore(dir, { lockTimeoutMs: 80, lockStaleMs: 150 });
  const storeB = createDurableTaskStore(dir, { lockTimeoutMs: 80, lockStaleMs: 150 });

  const taskA1 = storeA.createTask({ type: 'dual.a', title: 'Created by A' });
  const taskB1 = storeB.createTask({ type: 'dual.b', title: 'Created by B' });
  storeA.appendStep(taskB1.id, { step: 'step-from-a', status: 'completed', summary: 'A wrote to B' });
  storeB.appendStep(taskA1.id, { step: 'step-from-b', status: 'completed', summary: 'B wrote to A' });
  storeA.createTask({ type: 'dual.a2', title: 'Second from A' });
  storeB.completeTask(taskA1.id, { status: 'completed', summary: 'B completed A1' });
  storeA.completeTask(taskB1.id, { status: 'completed', summary: 'A completed B1' });

  const walSeqs = readFileSync(storeA.walFile, 'utf8').trim().split(/\r?\n/).map(line => JSON.parse(line).seq);
  assert.deepEqual(walSeqs, [1, 2, 3, 4, 5, 6, 7]);
  assert.equal(JSON.parse(readFileSync(storeA.snapshotFile, 'utf8')).lastSeq, 7);

  writeFileSync(storeA.lockFile, '999999:active-owner-token', 'utf8');
  assert.throws(() => storeA.createTask({ type: 'dual.blocked', title: 'Blocked' }), err => err.code === 'DURABLE_LOCK_TIMEOUT' && err.status === 503);
  assert.equal(readFileSync(storeA.lockFile, 'utf8'), '999999:active-owner-token');

  const past = new Date(Date.now() - 5000);
  utimesSync(storeA.lockFile, past, past);
  assert.equal(storeB.createTask({ type: 'dual.reclaimed', title: 'Reclaimed' }).status, 'running');
  assert.equal(existsSync(storeA.lockFile), false);
});
