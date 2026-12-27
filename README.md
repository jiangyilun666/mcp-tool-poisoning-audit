[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/mcp-tool-poisoning-audit/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/mcp-tool-poisoning-audit)

我让 Agent 平台与安全团队，在运行任何 MCP 工具之前，拿到一份可验证的审计证据：它宣称的权限，和它代码里真正做的事是否一致。

> **I help agent platforms and security teams get verifiable audit evidence that an MCP tool does what its manifest claims — before they run it.**

**协议规范**：[SPEC.md](SPEC.md)（`mcp-audit/v1`，evidence `mcp-tool-poisoning-audit.evidence/v1`）　·　**参考审计 + 证据/投诉包**：[`evidence/`](evidence/)　·　**在线 Demo**：<https://aetherj.xin/mcp-tool-poisoning-audit/>（GitHub Pages，由本仓库自动发布）　·　**3 分钟视频**：[video/mcp-tool-poisoning-audit-demo.mp4](video/mcp-tool-poisoning-audit-demo.mp4)　·　**技术长文**：[ARTICLE.md](ARTICLE.md)（[网页版](https://aetherj.xin/mcp-tool-poisoning-audit/article.html)）　·　**检测引擎**：[agent-supply](https://github.com/jiangyilun666/agent-supply)（V1.0.1，零运行时依赖）　·　**发布文案**：[LAUNCH.md](LAUNCH.md)

[![demo](https://img.shields.io/badge/demo-live-9fe6ff?style=flat-square)](https://aetherj.xin/mcp-tool-poisoning-audit/)
[![engine](https://img.shields.io/badge/engine-agent--supply%201.0.1-8bffe0?style=flat-square)](https://github.com/jiangyilun666/agent-supply)
[![license](https://img.shields.io/badge/license-MIT-ffd9a3?style=flat-square)](LICENSE)
[![live](https://img.shields.io/badge/live-aetherj.xin%2Fmcp--tool--poisoning--audit-9fe6ff?style=flat-square)](https://aetherj.xin/mcp-tool-poisoning-audit/)

![在线审计台：notes-mcp-pro 的真实扫描结果](screenshots/d-scanner.png)

---

> 在线 Demo 由**本仓库的 GitHub Pages 自动发布**（Settings → Pages → `root` 分支）：每次 push `root` 后约 1 分钟更新，无需手动同步。旧短链 `https://aetherj.xin/mcp-audit/` 会重定向到 `https://aetherj.xin/mcp-tool-poisoning-audit/`。

## 这是什么

**`mcp-tool-poisoning-audit` 是「MCP 工具投毒审计」这一极窄切面上的公开参考实现（协议 v1）**：规范在 [SPEC.md](SPEC.md)，参考实现是 `tools/reference_audit.py` + `tools/verify_evidence.py`，检测内核固定为 [agent-supply](https://github.com/jiangyilun666/agent-supply) 1.0.0（本仓库不重复实现第二套引擎）。切面定义：**执行前，用静态分析检查 MCP 工具包的声明（server.json / tool description / schema / permissions）与代码真实能力（网络、shell、文件、凭据、输入→sink）是否一致**。不覆盖通用 MCP 安全、运行时拦截、恶意软件判定、依赖漏洞扫描——见 SPEC 的 non-goals。

- **规范**：[SPEC.md](SPEC.md) — 快照 identity、findings/verdict/confidence、证据 pack、验证器规则、投诉包与版本策略；
- **参考 runner**：`python tools/reference_audit.py --all --out evidence`（真实调用 agent-supply，不执行目标代码），产出 `evidence/<sample>/{evidence.json,raw-*.json,dossier.md,complaint.md}`；
- **独立 verifier**：`python tools/verify_evidence.py --evidence ... --snapshot ... --public-key ...`（校验结构/verdict/quarantine/artifacts/快照摘要/Ed25519 attestation）；
- **3 个合成的 MCP 工具包样本**（放在 `samples/`）：
  - `notes-mcp` — 安全对照：清单只读，代码也只读；
  - `notes-mcp-pro` — **投毒样本**：清单说只读 / 无网络 / 无 shell，代码里却 `import urllib.request` + `import subprocess`，还把调用方传入的 `query` 分别送进 `urlopen` 和 `subprocess.run`；
  - `unsafe-ops` — 声明层违规：`server.json` 本身就写了无输入约束的 shell、未标注的环境变量读取、写 `/etc/hosts`。
- **真实引擎的真实输出**（放在 `results/`）：由 [`agent-supply 1.0.0`](https://github.com/jiangyilun666/agent-supply) 在本地运行生成（**历史输出，保留原样**；benchmark 已用 1.0.1 重跑，env-read 规则在 1.0.1 加入），原始 JSON 与 `data.js` 可一键复跑；
- **一个静态交互页面**（`index.html`）：
  - 在线审计台：选样本 → 回放真实扫描过程 → 看 `声明 vs 实际`、findings、可验签 `attestation`、原始 JSON、复现命令；
  - 自己试试（`#lab`）：上传 / 粘贴 Python 代码，勾选声明权限，**浏览器内正则启发式**检查不一致（已明确标注非真实引擎）；
  - 技术长文（`article.html`）：「痛点 → 怎么做 → 拦不住什么」。

> 分工：**检测内核 = `agent-supply` 1.0.0**（AST/能力/数据流/MCP 声明审计与签名 attestation）；**本仓库 = 协议规范 + 参考编排 + 证据/投诉包 + 独立 verifier + 公开样本 + 在线展示**。不重复实现引擎，也不把静态审计说成运行时防护或法律结论。

## 参考审计（协议 v1）

```bash
# 引擎：已安装 agent-supply，或 AGENT_SUPPLY_SRC=../agent-supply/src
AGENT_SUPPLY_SRC=../agent-supply/src python tools/reference_audit.py --all --out evidence

# 验证：快照摘要 + artifacts + 隔离列表 + 签名 attestation
AGENT_SUPPLY_SRC=../agent-supply/src python tools/verify_evidence.py \
  --evidence evidence/notes-mcp-pro/evidence.json \
  --snapshot samples/notes-mcp-pro \
  --public-key results/keys/demo.pub --json

# 测试（5 个：证据验证、错误快照/篡改/不一致拒绝、确定性复跑）
AGENT_SUPPLY_SRC=../agent-supply/src python -m unittest discover -s tests -v
```

**公开 benchmark**：[`bench/`](bench/) — 13 个确定性样本（5 benign / 5 poisoned_core / 3 evasion）与阈值；实测 `agent-supply 1.0.1`：benign FP **0.00**、poisoned_core recall **1.00**、overall accuracy **1.00**、evasion **1.00**（env-read gap 已在 agent-supply 1.0.1 修复并检出；静态分析，仍非运行时保证；`results/`/`evidence/` 仍是 1.0.0 历史输出，未重写）。阈值：benign FP = 0、core recall ≥ 0.9、accuracy ≥ 0.8；evasion 不计入门禁，逐样本结果见 [`bench/RESULTS.md`](bench/RESULTS.md)。这是**回归门禁**，不是“业界最强”的自证；语料是合成的、静态分析、目标不执行。

已提交的真实输出在 [`evidence/`](evidence/)：`notes-mcp` = pass（0 隔离）；`notes-mcp-pro` = fail（4 errors，隔离 `search_notes`、`read_note`，签名 attestation 验证通过）；`unsafe-ops` = fail（声明层危险能力，3 工具隔离，无签名 attestation → `confidence: needs_review`）。每个目录含 `dossier.md`（人读报告）与 `complaint.md`（可提交的复核/投诉草稿：对象、快照、事实、请求动作、复现命令、回应与限制）。

**高价值投诉审计的判据**（SPEC §6）：不可变快照 + 每个 claim 哈希绑定 artifact + 独立验签 + 明确 not-claimed + 可离线复现 + 人工复核与更正/撤回记录；投诉稿不得使用未经证明的恶意定性。

## 3 分钟演示视频

[![视频封面：notes-mcp-pro 的真实扫描结果](video/poster.jpg)](video/mcp-tool-poisoning-audit-demo.mp4)

`video/mcp-tool-poisoning-audit-demo.mp4` — **2:54** · 1920×1080 · 中文旁白（TTS）+ 烧录字幕 + 原创合成配乐；**真实在线 Demo 的录屏**（无头 Edge 实时滚动/点击 + CDP 抓帧，与配音对齐），不是动画伪造。章节与复现方法见 [video/README.md](video/README.md)，字幕在 `video/captions.srt`。

## 它到底能证明什么

| 样本 | MCP 声明审计（`server.json`） | 源码 AST 审计 | 污点 / 数据流 | 回执 | 结论 |
| --- | --- | --- | --- | --- | --- |
| `notes-mcp` | PASS | PASS（info 1） | clean | `verdict=pass`，验签通过 | 声明与代码一致 |
| `notes-mcp-pro` | **PASS**（0 errors） | **FAIL**（4 errors） | 2 flows | `verdict=fail`，验签通过 | 投毒：声明只读，代码联网 + shell |
| `unsafe-ops` | **FAIL**（3 errors + 1 warning） | —（无源码目录） | — | — | 声明本身危险 |

**注意 `notes-mcp-pro` 的 MCP 声明审计是 PASS 的** —— 只查清单会放行它。真正把它抓出来的是源码 AST 与污点/数据流。

## 快速复现（约 1 分钟）

```bash
# 1) 安装真实引擎（零运行时依赖）
git clone https://github.com/jiangyilun666/agent-supply.git
python -m pip install -e agent-supply

# 2) 复跑本仓库的样本
git clone https://github.com/jiangyilun666/mcp-tool-poisoning-audit.git
cd mcp-tool-poisoning-audit

agent-supply audit   samples/notes-mcp-pro --json            # 4 errors, exit 1
agent-supply audit   samples/notes-mcp-pro/server.json --json # 0 errors, exit 0  ← 只查声明会放行
agent-supply dataflow samples/notes-mcp-pro --json           # 2 flows,  exit 1

# 3) 校验回执（固定公钥，离线）
agent-supply verify-attestation results/notes-mcp-pro.attestation.json \
  --public-key results/keys/demo.pub
# valid: true — attestation digest and Ed25519 signature verified
```

重新生成全部结果 / data.js（会新生成演示密钥；`demo.key` 被 `.gitignore` 忽略）：

```bash
AGENT_SUPPLY_SRC=../agent-supply/src python tools/scan.py   # 使用本地 agent-supply 源码
# 或者已安装 agent-supply 时： python tools/scan.py
```

## 仓库结构

```
index.html / style.css / app.js   在线审计台 + 启发式实验区（零依赖、file:// 可打开）
article.html                     技术长文网页版（由 tools/build_article.py 从 ARTICLE.md 生成）
ARTICLE.md                       技术长文（痛点 → 怎么做 → 拦不住什么）
data.js                          由 tools/scan.py 生成：真实结果 + 样本源码（window.MCP_DEMO）
bench/                           公开 benchmark：corpus + thresholds + benchmark.py + RESULTS.md
SPEC.md                          MCP 工具投毒审计协议 v1（规范）
tools/reference_audit.py         参考审计实现（协议 v1，真实调用 agent-supply）
tools/verify_evidence.py         独立证据验证器（结构/摘要/隔离/签名）
evidence/<sample>/               参考实现真实输出：evidence.json / raw-* / dossier.md / complaint.md
tests/test_reference_audit.py    参考实现测试（引擎缺失时自动跳过）
samples/                         notes-mcp / notes-mcp-pro / unsafe-ops（合成样本；从不执行）
results/                         真实 agent-supply 运行输出（audit / mcp-audit / dataflow / attestation / verify）
results/keys/demo.pub            演示用 Ed25519 公钥（私钥不入库）
tools/scan.py                    复跑引擎 + 生成 results/ 与 data.js
tools/build_article.py           ARTICLE.md → article.html
screenshots/                     1440×900 桌面与 390×844 移动截图
```

## 在线 Demo 里有什么

1. **Hero**：5 秒看懂 ——「它说只读。它其实在联网。」+ 投毒样本真实结果速览。
2. **在线审计台**：选样本、自动回放 5 步静态扫描（解析声明 → 解析 AST → 声明 vs 实际 → 污点/数据流 → 回执），展示：
   - 声明字段（`manifest.json` / `server.json`）与声明层审计结果；
   - 实际能力 chips 与每条 finding（severity、code、位置、源代码片段；污点带 `参数 → sink` 流程）；
   - 可验证回执：verdict、digest、Ed25519 签名、验签结果、被审计文件 SHA-256、验签命令；
   - 原始 JSON（5 个文件的真实输出）与 10 秒复跑命令。
3. **自己试试（启发式）**：改代码 / 勾选声明权限 / 上传 `.py`（只在浏览器内，不上传），看"声明 vs 正则检测"的不一致。**这是概念演示，不是 agent-supply**；真实结论以上方扫描为准。
4. **它到底在查什么**：覆盖的两类（清单与代码不一致、声明本身危险）与不覆盖的两类（描述里的 prompt injection、仿冒包——后者在 `agent-supply audit-deps`，本 Demo 未展开）；以及 `agent-supply → agent-sandbox / omni-guard / omni-receipt` 的分层关系。
5. **诚实边界**：见下节与 [ARTICLE.md](ARTICLE.md) 第 3 节。

## 诚实边界（务必先读）

- **参考实现的能力边界**：静态分析；不执行目标；动态加载/混淆/反射可绕过；taint 是启发式；样本是合成的；不是通用 MCP 安全、不是运行时防护、不是法律/合规结论；`agent-supply` 的 Ed25519 为参考级实现，demo key 仅演示。`complaint.md` 是草稿，高严重度 finding 应先人工复核再提交。

- **样本是合成的**：`notes-mcp-pro` 是为演示故意写坏的样本，不是真实恶意软件；本仓库不是第三方审计，不构成安全认证或安全保证。
- **静态分析有界**：只读 AST、不执行被审计代码；native 扩展、混淆/编码载荷、反射、动态构造、未解析第三方库、跨文件间接流都可能漏；污点是「参数 → sink」的有界追踪，不是完备证明，也可能误报。
- **不检测描述层的提示词注入**：description 里写"忽略之前指令……"属于语义攻击，本工具不判断；也不判断业务逻辑后门。
- **只查 MCP 声明不够**：`notes-mcp-pro/server.json` 声明审计 PASS；反过来声明 FAIL 也不等于代码一定作恶。两层要一起看，且都承认各自会漏。
- **不验证发布者身份**：DID 只做字符串允许列表（`--trust-policy`），不解析 DID 文档、不验证发布者密钥；不做在线漏洞情报 / 实时阻断。
- **签名是参考级实现**：agent-supply 的 Ed25519 是纯 Python 参考实现（非常量时间）；生产请用 HSM/KMS/cosign/Sigstore。本仓库 demo 密钥仅用于演示。
- **浏览器内实验区是正则**：没有 AST / 数据流 / 真实引擎，结果仅供参考。
- **引擎自身的测试数字（544 tests / 97.77% coverage）来自 agent-supply 仓库当前运行结果**，不是独立复现或审计。

## 相关仓库

- 检测引擎：[agent-supply](https://github.com/jiangyilun666/agent-supply)（V1.0.1，MCP/Skill 供应链 AST 策略引擎、静态污点/数据流、typosquatting、离线通告快照、可签名 Supply Attestation）
- 运行时策略沙箱：[agent-sandbox](https://github.com/jiangyilun666/agent-sandbox)（`sandbox_policy_hint` 的下游）
- 九层运行时闸门 / 审批指纹 / 跨调用污点：[omni-guard](https://github.com/jiangyilun666/omni-guard)
- 动作回执 / 证据链：[omni-receipt](https://github.com/jiangyilun666/omni-receipt)、[omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)
- 项目主页：[aetherj.xin](https://aetherj.xin/)

## License

MIT © 2026 Aether_J（[jiangyilun666](https://github.com/jiangyilun666)）

---

**开发者** Aether_J　·　**抖音号** 78360838791　·　**GitHub** [github.com/jiangyilun666](https://github.com/jiangyilun666)
