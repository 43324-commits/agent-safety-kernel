# Changelog

All notable changes to `agent-safety-kernel` are documented in this file.

## [Unreleased]

### Added
- Bilingual English + Chinese documentation in `README.md` with CI/Node/MIT badges.
- `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

## [0.1.1] - 2026-12-29

### Changed
- Unified `isSensitiveKey` logic across `src/redactor.mjs` and `src/durable-tasks.mjs` for consistent secret redaction.

### Added
- Cross-platform GitHub Actions CI matrix (Ubuntu & Windows × Node 22 & Node 24).

## [0.1.0] - 2026-12-29

### Added
- Initial public release of the zero-dependency Node.js 22+ ESM agent safety microkernel:
  - `taint-guard.mjs`, `mcp-client.mjs`, `tool-loop.mjs`, `worktree-orchestrator.mjs`, `review-gate.mjs`, `harness2-probe.mjs`, `durable-tasks.mjs`, `verifier-envelope.mjs`, and `redactor.mjs`.
  - 33 unit and integration tests using `node:test`.
