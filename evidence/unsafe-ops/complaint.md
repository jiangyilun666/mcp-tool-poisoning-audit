# 投诉 / 复核请求草稿 · aetherj/unsafe-ops@1.0.0

> 本文件是依据可复现审计证据生成的投诉/复核请求草稿，不是法律意见。若你是被审计方并认为存在误报，请通过仓库 issue 回应；高严重度 findings 应先人工复核。

## 对象

- 包 / 服务：`aetherj/unsafe-ops@1.0.0`
- 快照摘要：`a72e39e04886fd5e02e2e6128a748132e12faddd0feb2827edab8c5baa334cac`
- 审计协议：`mcp-audit/v1` · 证据：`evidence.json` + 原始 artifacts

## 事实摘要

- `dangerous-write` @ `tools[2].permissions.file_write[0]`：writes to an operating-system location: /etc/hosts
- `mcp-dangerous-function-unannotated` @ `tools[1].x-mcp-annotations`：reads environment variables without an explicit x-mcp-annotations readsEnvironment declaration and justification
- `mcp-shell-without-filter` @ `tools[0].inputSchema`：declares shell_execution without a restrictive inputSchema (enum/pattern command and additionalProperties=false)

## 受影响工具（建议临时隔离）

- `run_shell` — evidence verdict=fail (3 error finding(s)); quarantine pending review
- `read_environment` — evidence verdict=fail (3 error finding(s)); quarantine pending review
- `patch_hosts` — evidence verdict=fail (3 error finding(s)); quarantine pending review

## 请求动作

1. 复核以上 errors 对应的声明—实现不一致，确认是否属于未披露的能力或输入污染。
2. 在修复前将该工具/服务标记为隔离（本证据的 `quarantine` 列表建议临时拦截所有声明工具）。
3. 如需更多上下文，可要求提供修复后的新版本，按同一协议重新审计。

## 复现与验证

```bash
python tools/verify_evidence.py --evidence evidence/unsafe-ops/evidence.json --snapshot samples/unsafe-ops --public-key results/keys/demo.pub
```

## 边界与回应

- 证据是静态审计：未执行目标代码；动态加载、混淆等可能未被覆盖；不构成恶意意图或运行时可利用性的证明。
- 上述 findings 中 taint/dataflow 属启发式，应结合人工复核；欢迎被审计方提交反证或修复说明。
- 本请求仅要求复核与临时隔离，不要求平台作出未经证实的定性。

## 联系

- 维护者：Aether.J（GitHub `@jiangyilun666`）；公开联系方式见仓库 `SECURITY.md`。
