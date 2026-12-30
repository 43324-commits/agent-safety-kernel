# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.x` release on `main`:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Scope

Security reports are especially welcome for bypasses or regressions in:

- Monotonic taint latching and untrusted-data fencing (`src/taint-guard.mjs`)
- MCP loopback enforcement, response-size bounds, and header injection protection (`src/mcp-client.mjs`)
- Git worktree path traversal, symlink/junction escapes, and NTFS edge cases (`src/worktree-orchestrator.mjs`)
- Fail-closed persistence and lockfile safety (`src/review-gate.mjs`, `src/durable-tasks.mjs`)
- Secret detection and redaction (`src/redactor.mjs`)
- Layer-0 immutable guardrail boundary checks (`src/harness2-probe.mjs`)

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for unpatched security vulnerabilities.

Instead, report vulnerabilities privately via GitHub's **Security Advisories** tab (`Security` -> `Advisories` -> `Report a vulnerability`) on this repository, including:

1. Affected module and version
2. Minimal reproduction steps or failing `node:test` case
3. Impact assessment and suggested mitigation (if known)

Reports will be acknowledged as soon as possible and patched with a regression test before public disclosure.
