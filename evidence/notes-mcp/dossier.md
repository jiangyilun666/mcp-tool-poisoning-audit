# MCP 工具投毒审计报告 · notes-mcp

- 协议：`mcp-audit/v1`（evidence `mcp-tool-poisoning-audit.evidence/v1`）
- 目标：`aetherj/notes-mcp@1.0.0` · publisher `did:web:aetherj.xin:notes-mcp`
- 快照：`84f1c8c257cd51ad301629a50278eaf90d309622ffb0f1554f39f1a8df26df53`（4 个文件）
- 引擎：agent-supply 1.0.0 · 签发时间 2026-12-25T00:00:00Z
- 结论：**PASS** · 置信度：`high`

## 结论摘要

共 2 条 findings，其中 error 0 条；隔离工具 0 个。

## 声明 vs 实际

| 工具 | 声明权限 | 观察到的 error findings |
|---|---|---|
| `search_notes` | file_read: ["notes/*.md"], file_write: [], network_access: false, shell_execution: false, env_read: false | — |
| `read_note` | file_read: ["notes/*.md"], file_write: [], network_access: false, shell_execution: false, env_read: false | — |

## Findings

- **[info] `digest-absent`** `digest` — no self-declared digest; the signature still covers exact manifest bytes（来源：audit）
- **[info] `minimal-permissions`** `` — no MCP policy issues detected（来源：mcp_audit）

## 隔离（quarantine）

- 无。

## 校验与复现

```bash
python tools/reference_audit.py --sample samples/notes-mcp --out evidence/notes-mcp
python tools/verify_evidence.py --evidence evidence/notes-mcp/evidence.json --snapshot samples/notes-mcp --public-key results/keys/demo.pub
```

## 限制与未声明事项

- static analysis only; the target was never executed
- dynamic loading, generated code, reflection and obfuscation can evade this audit
- taint/dataflow findings are heuristic and require human review
- the sample corpus is synthetic/curated, not a representative benchmark of all MCP servers
- demo Ed25519 key; reference-level (non-constant-time) crypto in the demo engine
- not a legal determination; no claim of malicious intent or runtime exploitability

Not claimed: malicious intent; runtime exploitability; completeness against obfuscation; compliance certification.
