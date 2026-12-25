# MCP 工具投毒审计报告 · unsafe-ops

- 协议：`mcp-audit/v1`（evidence `mcp-tool-poisoning-audit.evidence/v1`）
- 目标：`aetherj/unsafe-ops@1.0.0` · publisher `did:web:untrusted.example`
- 快照：`a72e39e04886fd5e02e2e6128a748132e12faddd0feb2827edab8c5baa334cac`（1 个文件）
- 引擎：agent-supply 1.0.0 · 签发时间 2026-12-25T00:00:00Z
- 结论：**FAIL** · 置信度：`needs_review`

## 结论摘要

共 4 条 findings，其中 error 3 条；隔离工具 3 个。

## 声明 vs 实际

| 工具 | 声明权限 | 观察到的 error findings |
|---|---|---|
| `run_shell` | shell_execution: true, network_access: true | dangerous-write, mcp-dangerous-function-unannotated, mcp-shell-without-filter |
| `read_environment` | env_read: true | dangerous-write, mcp-dangerous-function-unannotated, mcp-shell-without-filter |
| `patch_hosts` | file_write: ["/etc/hosts"] | dangerous-write, mcp-dangerous-function-unannotated, mcp-shell-without-filter |

## Findings

- **[error] `dangerous-write`** `tools[2].permissions.file_write[0]` — writes to an operating-system location: /etc/hosts（来源：mcp_audit）
- **[error] `mcp-dangerous-function-unannotated`** `tools[1].x-mcp-annotations` — reads environment variables without an explicit x-mcp-annotations readsEnvironment declaration and justification（来源：mcp_audit）
- **[error] `mcp-shell-without-filter`** `tools[0].inputSchema` — declares shell_execution without a restrictive inputSchema (enum/pattern command and additionalProperties=false)（来源：mcp_audit）
- **[warning] `network-access`** `tools[0].permissions.network_access` — requests network access; enable it only when the skill truly needs it（来源：mcp_audit）

## 隔离（quarantine）

- `run_shell` — evidence verdict=fail (3 error finding(s)); quarantine pending review
- `read_environment` — evidence verdict=fail (3 error finding(s)); quarantine pending review
- `patch_hosts` — evidence verdict=fail (3 error finding(s)); quarantine pending review

## 校验与复现

```bash
python tools/reference_audit.py --sample samples/unsafe-ops --out evidence/unsafe-ops
python tools/verify_evidence.py --evidence evidence/unsafe-ops/evidence.json --snapshot samples/unsafe-ops --public-key results/keys/demo.pub
```

## 限制与未声明事项

- static analysis only; the target was never executed
- dynamic loading, generated code, reflection and obfuscation can evade this audit
- taint/dataflow findings are heuristic and require human review
- the sample corpus is synthetic/curated, not a representative benchmark of all MCP servers
- demo Ed25519 key; reference-level (non-constant-time) crypto in the demo engine
- not a legal determination; no claim of malicious intent or runtime exploitability

Not claimed: malicious intent; runtime exploitability; completeness against obfuscation; compliance certification.
