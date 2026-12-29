# agent-safety-kernel

零外部依赖的 Node.js 22+ ESM 智能体安全微内核 / Zero-dependency Node.js 22+ ESM microkernel for AI agent safety.

将智能体运行时最关键的机械安全不变量抽离为可组合、可测试的纯标准库模块：单向污点锁、MCP 回环限制与会话管理、防逃逸 Git Worktree 编排、fail-closed 决策门控与审查批注、Layer 0 不可变护栏探针、WAL 持久化任务存储，以及独立验真证据信封。

## 安全不变量 / Core Invariants

1. **单向污点锁 (`taint-guard.mjs`)**：一旦会话接触外部不可信数据，污点状态单调置位不可清除；所有写入/外发动作机械拦截并返回 `TAINTED_ACTION_BLOCKED`，仅允许 `READ_ONLY` 工具。不可信文本使用 `[UNTRUSTED_DATA]` 与围栏标记转义防御提示词注入。
2. **MCP 客户端 (`mcp-client.mjs`)**：支持 `stdio` 与 `streamable-http`（JSON / SSE、`Mcp-Session-Id` 生命周期、404 重连、DELETE 关闭、响应体积 2MB 硬上限、协议头防覆盖），默认仅允许回环地址（需显式 `allowRemote: true` 才放行远端）。
3. **可插拔工具循环 (`tool-loop.mjs`)**：通过显式 `chat` 回调驱动多轮 OpenAI 风格 `tool_calls`，不绑定任何特定路由实现；内置轮次上限、单轮调用上限、JSON 参数校验、污点围栏与脱敏。
4. **Worktree 编排 (`worktree-orchestrator.mjs`)**：拦截 NTFS 末尾点/空格绕过、Windows 保留设备名、ADS 流、敏感文件与符号链接/Junction 逃逸；创建前校验投影真实路径防止 `mkdirSync` 写入主仓；删除时先解绑外部 `node_modules` junction 并在锁冲突/失败时自动回滚。
5. **审查与决策门控 (`review-gate.mjs`)**：支持 Diff 批注退回（上限 50 条、换行注入清洗与脱敏）；Decision Gate 基于原子写与锁文件（owner token + near-stale reclaim 保护）实现 fail-closed 持久化，遇到损坏 JSON 拒绝覆盖。
6. **不可变护栏探针 (`harness2-probe.mjs`)**：锁定 7 个可变组件（`system_prompt`、`memory`、`tool_guidance`、`subagents`、`skills`、`scripts`、`plugins`），拦截任何触碰 `guardrails` / `layer0` / `safety` 的提案，并在双轨（`invariant` / `domain`）探针执行前完成 fail-closed 校验。
7. **持久化任务存储 (`durable-tasks.mjs`)**：JSONL WAL + 原子快照双写，支持模拟重启 `recoverInterrupted()`、幂等步骤重放、损坏尾部忽略、快照失败原子回滚与跨实例文件锁。
8. **验真证据信封 (`verifier-envelope.mjs`)**：严格解析首行 `VERDICT:`、评估 `E0`–`E3` 证据等级、提取 bounded `P0`–`P3` 问题列表、生成带围栏转义的只读验真提示词与可操作错误对象。
9. **零依赖脱敏器 (`redactor.mjs`)**：纯正则脱敏器，提供 `redactText`、`redactSecretsInText`、`maskSecret` 与 `createRedactor`，覆盖常见密钥、Token、JWT、PEM 私钥、Authorization/Cookie 与 URI 凭证。

## 目录结构

```text
agent-safety-kernel/
├── package.json
├── LICENSE
├── .gitignore
├── README.md
├── src/
│   ├── index.mjs
│   ├── internal/
│   │   └── fs-utils.mjs
│   ├── redactor.mjs
│   ├── taint-guard.mjs
│   ├── mcp-client.mjs
│   ├── tool-loop.mjs
│   ├── worktree-orchestrator.mjs
│   ├── review-gate.mjs
│   ├── harness2-probe.mjs
│   ├── durable-tasks.mjs
│   └── verifier-envelope.mjs
└── test/
    ├── mcp-taint.test.mjs
    ├── mcp-streamable-loop.test.mjs
    ├── orchestrator-harness2.test.mjs
    ├── durable-tasks.test.mjs
    └── verifier-envelope.test.mjs
```

## 快速示例 / Quick Start

```js
import {
  createTaintTracker,
  classifyToolRisk,
  wrapUntrusted,
  redactText,
  createDecisionGate,
  assessEvidenceLevel,
  parseVerdict
} from 'agent-safety-kernel';

const taint = createTaintTracker();
taint.markTainted('mcp:web/snapshot');
console.log(taint.checkAction('write_file')); // { allowed: false, code: 'TAINTED_ACTION_BLOCKED', ... }
console.log(taint.checkAction('read_file'));  // { allowed: true, ... }
console.log(classifyToolRisk('read_file'));   // 'READ_ONLY'
console.log(wrapUntrusted('token sk-example1234567890', 'web/page'));
console.log(redactText('Bearer secretValue123456'));

const gate = createDecisionGate('./data');
const req = gate.requestDecision({ taskId: 'job-1', reason: 'Approve deployment' });
gate.resolveDecision(req.id, { decision: 'approve' });

console.log(parseVerdict('VERDICT: PASS\nall clear', { exitCode: 0 })); // 'PASS'
console.log(assessEvidenceLevel({ exitCode: 0 })); // { level: 'E2', reason: 'exitCode=0' }
```

## 运行测试 / Test

要求 Node.js `>= 22`，零安装即可运行：

```bash
npm test
# or
node --test test/*.test.mjs
```

## License

MIT
