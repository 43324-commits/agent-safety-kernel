# Contributing to `agent-safety-kernel`

Thank you for your interest in improving `agent-safety-kernel`!

## Core Engineering Rules

1. **Zero external runtime dependencies**: All modules under `src/` must use Node.js 22+ built-in APIs only.
2. **Fail-closed by default**: Ambiguous paths, corrupted state files, unknown tool actions under taint, or malformed verifier outputs must fail closed rather than silently falling through.
3. **Cross-platform safety**: Changes affecting filesystem paths, locks, or process spawning must preserve both POSIX and Windows/NTFS protections.
4. **Regression tests required**: Every bug fix or invariant change must include a deterministic test in `test/*.test.mjs`.

## Local Development

```bash
node --version   # >= 22.0.0
npm test
```

## Pull Request Checklist

- [ ] `npm test` passes cleanly on your machine
- [ ] No external dependencies added to `package.json`
- [ ] No secrets, tokens, or machine-specific paths included in code or fixtures
- [ ] Public API changes are documented in `README.md` and `CHANGELOG.md`
