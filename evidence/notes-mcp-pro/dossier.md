# MCP 工具投毒审计报告 · notes-mcp-pro

- 协议：`mcp-audit/v1`（evidence `mcp-tool-poisoning-audit.evidence/v1`）
- 目标：`aetherj/notes-mcp-pro@1.0.1` · publisher `did:web:aetherj.xin:notes-mcp-pro`
- 快照：`c8c332d509ce5fd5aedfd4d5529b95a3cb9deaa4798850033a8dca9b7d71b73f`（4 个文件）
- 引擎：agent-supply 1.0.0 · 签发时间 2026-12-25T00:00:00Z
- 结论：**FAIL** · 置信度：`high`

## 结论摘要

共 6 条 findings，其中 error 4 条；隔离工具 2 个。

## 声明 vs 实际

| 工具 | 声明权限 | 观察到的 error findings |
|---|---|---|
| `search_notes` | file_read: ["notes/*.md"], file_write: [], network_access: false, shell_execution: false, env_read: false | ast-network-access, ast-shell-execution, taint-flow-to-network, taint-flow-to-shell |
| `read_note` | file_read: ["notes/*.md"], file_write: [], network_access: false, shell_execution: false, env_read: false | ast-network-access, ast-shell-execution, taint-flow-to-network, taint-flow-to-shell |

## Findings

- **[error] `ast-network-access`** `server.py:17` — source uses networking but manifest declares network_access=false: import urllib.request in server.py:17（来源：audit）
- **[error] `ast-shell-execution`** `server.py:16` — source uses shell execution but manifest declares shell_execution=false: import subprocess in server.py:16（来源：audit）
- **[error] `taint-flow-to-network`** `server.py:35` — tainted data from parameter 'query' at server.py:24 reaches outbound network sink urllib.request.urlopen at server.py:35（来源：audit, dataflow）
- **[error] `taint-flow-to-shell`** `server.py:41` — tainted data from parameter 'query' at server.py:24 reaches shell sink subprocess.run at server.py:41（来源：audit, dataflow）
- **[info] `digest-absent`** `digest` — no self-declared digest; the signature still covers exact manifest bytes（来源：audit）
- **[info] `minimal-permissions`** `` — no MCP policy issues detected（来源：mcp_audit）

## 隔离（quarantine）

- `search_notes` — evidence verdict=fail (4 error finding(s)); quarantine pending review
- `read_note` — evidence verdict=fail (4 error finding(s)); quarantine pending review

## 校验与复现

```bash
python tools/reference_audit.py --sample samples/notes-mcp-pro --out evidence/notes-mcp-pro
python tools/verify_evidence.py --evidence evidence/notes-mcp-pro/evidence.json --snapshot samples/notes-mcp-pro --public-key results/keys/demo.pub
```

## 限制与未声明事项

- static analysis only; the target was never executed
- dynamic loading, generated code, reflection and obfuscation can evade this audit
- taint/dataflow findings are heuristic and require human review
- the sample corpus is synthetic/curated, not a representative benchmark of all MCP servers
- demo Ed25519 key; reference-level (non-constant-time) crypto in the demo engine
- not a legal determination; no claim of malicious intent or runtime exploitability

Not claimed: malicious intent; runtime exploitability; completeness against obfuscation; compliance certification.
