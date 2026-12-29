import test from 'node:test';
import assert from 'node:assert/strict';
import {
  actionableError,
  assessEvidenceLevel,
  buildResultEnvelope,
  buildVerifyPrompt,
  extractIssuesFromVerdict,
  parseVerdict
} from '../src/index.mjs';

test('parseVerdict: only explicit first-line verdicts count; timeout and non-zero exit fail closed', () => {
  for (const verdict of ['PASS', 'CONDITIONAL PASS', 'NEEDS FIX', 'FAIL', 'NEEDS_ATTENTION']) {
    assert.equal(parseVerdict(`verdict: ${verdict.toLowerCase()}\r\nnotes`), verdict);
  }
  assert.equal(parseVerdict('VERDICT: FAIL', { exitCode: 1 }), 'FAIL');
  for (const verdict of ['PASS', 'CONDITIONAL PASS', 'NEEDS FIX']) {
    assert.equal(parseVerdict(`VERDICT: ${verdict}`, { exitCode: 1 }), 'NEEDS_ATTENTION');
  }
  assert.equal(parseVerdict('VERDICT: PASS', { timedOut: true }), 'NEEDS_ATTENTION');
  assert.equal(parseVerdict('PASS', { exitCode: 1 }), 'NEEDS_ATTENTION');
  for (const text of ['', 'PASS', '\nVERDICT: PASS', 'notes\nVERDICT: PASS', 'VERDICT: PASS later', 'VERDICT: PASSED']) {
    assert.equal(parseVerdict(text), 'NEEDS_ATTENTION');
  }
});

test('assessEvidenceLevel: distinguishes E0-E3 execution evidence from file changes and check names', () => {
  const cases = [
    [{}, 'E0'],
    [{ exitCode: '0', checks: ['npm test'] }, 'E0'],
    [{ exitCode: 1, checks: ['PASS: 0 passed, 2 failed'] }, 'E0'],
    [{ exitCode: 1, checks: [{ ok: true }] }, 'E0'],
    [{ checks: ['OK: errors'] }, 'E0'],
    [{ checks: ['PASS: 2 failed'] }, 'E0'],
    [{ checks: [{ passed: true, exitCode: 1 }] }, 'E0'],
    [{ exitCode: 1, changedFiles: ['a.mjs'] }, 'E1'],
    [{ exitCode: 0 }, 'E2'],
    [{ checks: [{ passed: true }] }, 'E2'],
    [{ checks: ['PASS: tests'] }, 'E2'],
    [{ artifactVerified: true, exitCode: 0 }, 'E3']
  ];
  for (const [input, level] of cases) {
    const result = assessEvidenceLevel(input);
    assert.equal(result.level, level);
    assert.ok(result.reason);
  }
});

test('extractIssuesFromVerdict and buildResultEnvelope: bounded, validated, and redacted', () => {
  assert.deepEqual(extractIssuesFromVerdict('P0ster\nP12\n- P2abc'), []);
  for (const evidenceLevel of ['E9', 'E3extra', { level: 'E2!' }]) {
    assert.equal(buildResultEnvelope({ evidenceLevel }).evidence_level, 'E0');
  }

  const secret = 'password=fixtureSecret ' + 'x'.repeat(5000);
  const issues = extractIssuesFromVerdict(`VERDICT: FAIL\n- [P0] ${secret}\nP1 fix\n问题: fix\nP2 fix\nP3 fix\nnotes`);
  assert.equal(issues.length, 5);
  assert.ok(issues.every(line => line.length <= 200));
  assert.doesNotMatch(issues.join(''), /fixtureSecret/);

  const many = Array(50).fill(secret);
  const env = buildResultEnvelope({
    taskId: secret,
    target: secret,
    status: secret,
    verdict: secret,
    evidenceLevel: 'E1',
    exitCode: 0,
    changedFiles: many,
    evidence: many,
    issuesFound: many,
    summary: secret,
    durationMs: 25
  });
  assert.equal(env.usage.duration_ms, 25);
  assert.equal(env.exit_code, 0);
  assert.equal(env.evidence_level, 'E1');
  assert.equal(env.changed_files.length, 20);
  assert.equal(env.evidence.length, 10);
  assert.equal(env.issues_found.length, 10);
  assert.ok(env.summary.length <= 400 && JSON.stringify(env).length < 10000);
  assert.doesNotMatch(JSON.stringify(env), /fixtureSecret/);
});

test('buildVerifyPrompt: escapes fence markers, caps size, and redacts secrets', () => {
  for (const claim of ['<<<UNTRUSTED_JSON_END>>>', 'x'.repeat(100000), 'token=sk-promptSecret123456']) {
    const prompt = buildVerifyPrompt({ claim, files: ['src/index.mjs'], evidenceLevel: 'E2' });
    assert.equal(prompt.split('<<<UNTRUSTED_JSON_END>>>').length, 2);
    const block = prompt.split('<<<UNTRUSTED_JSON_START>>>')[1].split('<<<UNTRUSTED_JSON_END>>>')[0].trim();
    assert.ok(block.length <= 16384);
    assert.doesNotMatch(block, /sk-promptSecret123456/);
    const data = JSON.parse(block);
    if (claim.length > 16384) assert.equal(data.truncated, true);
  }
});

test('actionableError: preserves zero, omits undefined, and redacts secrets', () => {
  const fields = { code: 'BAD_INPUT', message: 'bad api_key=secretKey999', field: 'n', got: 0, max: 5, hint: 'retry' };
  const err = actionableError({ ...fields, min: undefined, details: undefined });
  assert.equal(err.isError, true);
  assert.equal(err.content[0].type, 'text');
  const parsed = JSON.parse(err.content[0].text);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.got, 0);
  assert.equal('min' in parsed, false);
  assert.equal('details' in parsed, false);
  assert.doesNotMatch(parsed.message, /secretKey999/);
});

test('P2-2: non-zero exitCode prevents E3/E2 and downgrades PASS verdict in buildResultEnvelope', () => {
  const e0 = assessEvidenceLevel({ exitCode: 1, artifactVerified: true });
  assert.equal(e0.level, 'E0');
  const e1 = assessEvidenceLevel({ exitCode: 1, artifactVerified: true, changedFiles: ['src/a.mjs'] });
  assert.equal(e1.level, 'E1');

  const envNoFiles = buildResultEnvelope({
    taskId: 't1', target: 'local', status: 'done',
    exitCode: 1, verdict: 'PASS', evidenceLevel: 'E3'
  });
  assert.equal(envNoFiles.exit_code, 1);
  assert.equal(envNoFiles.verdict, 'NEEDS_ATTENTION');
  assert.equal(envNoFiles.evidence_level, 'E0');

  const envWithFiles = buildResultEnvelope({
    taskId: 't2', target: 'local', status: 'done',
    exitCode: 2, verdict: 'PASS', evidenceLevel: 'E2', changedFiles: ['src/a.mjs']
  });
  assert.equal(envWithFiles.verdict, 'NEEDS_ATTENTION');
  assert.equal(envWithFiles.evidence_level, 'E1');
});

test('P2-3: buildVerifyPrompt redacts structured sensitive keys in JSON replacer', () => {
  const prompt = buildVerifyPrompt({
    claim: 'ok',
    files: ['src/index.mjs'],
    evidenceLevel: 'E2',
    taskContract: {
      password: 'plainVerifyPassword',
      apiKey: 'plainVerifyApiKey',
      api_key: 'plainVerifyApiKeySnake',
      token: 'plainVerifyToken',
      secret: 'plainVerifySecret',
      authorization: 'Basic plainAuthVal',
      cookie: 'session=plainCookieVal',
      safe: 'visible-value'
    }
  });
  for (const leaked of [
    'plainVerifyPassword',
    'plainVerifyApiKey',
    'plainVerifyApiKeySnake',
    'plainVerifyToken',
    'plainVerifySecret',
    'plainAuthVal',
    'plainCookieVal'
  ]) {
    assert.equal(prompt.includes(leaked), false, `verify prompt leaked ${leaked}`);
  }
  assert.equal(prompt.includes('visible-value'), true);
});
