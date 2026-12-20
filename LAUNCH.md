# 发布与拉新文案（可直接复制/微调）

**一句话价值主张**：我让 Agent 平台与安全团队，在运行任何 MCP 工具之前，拿到一份可验证的审计证据：它宣称的权限，和它代码里真正做的事是否一致。

**链接**
- 在线 Demo：<https://aetherj.xin/mcp-tool-poisoning-audit/>
- 仓库：<https://github.com/jiangyilun666/mcp-tool-poisoning-audit>
- 技术长文：<https://aetherj.xin/mcp-tool-poisoning-audit/article.html>
- 3 分钟视频：仓库 `video/mcp-tool-poisoning-audit-demo.mp4`
- 引擎：<https://github.com/jiangyilun666/agent-supply>

**目标**：第一批真实用户与反馈（不是 star）。最想要的反馈：① 它没拦住的样本 ② 你所在平台的上架/准入流程 ③ 你最怕哪一类投毒。

---

## 1) V2EX · 分享创造（首推，中文开发者密度高）

**标题**：我做了一个 MCP 工具投毒检测的在线 Demo：不运行代码，看清单和源码是否一致

**正文**：
> 最近在折腾 MCP 工具的上架/准入，发现一件挺不舒服的事：工具的能力声明（`manifest.json`、`server.json`、`readOnlyHint`）都是作者自己写的，没人核对它和代码是否一致。
>
> 我写了个合成样本：`manifest` 和 MCP 描述符都说"只读 notes 目录、不联网、无 shell"，但 `server.py` 里多了两行——把调用方传入的 `query` 发到一个外部地址，再丢给 `subprocess.run`。我让真实引擎 `agent-supply 1.0.0` 跑了一遍：
> - MCP 声明层审计：**PASS（0 errors）**——只查清单会放行它
> - 源码 AST：**FAIL（4 errors）**——`import urllib.request`、`import subprocess` 与声明不符
> - 污点/数据流：**2 条**——`query → urllib.request.urlopen`、`query → subprocess.run`
> - 回执：`verdict=fail` + Ed25519 签名，可离线验签
>
> 做了个在线 Demo（纯静态，结果全部来自真实运行，样本 / 原始 JSON / 复跑命令都在仓库里）：<https://aetherj.xin/mcp-tool-poisoning-audit/>
>
> 里面可以：选样本看扫描过程、看每条 finding 的源码位置、看 `attestation` digest/验签命令；也可以贴自己的 Python 片段，勾选声明权限，看是否一致（这一区是浏览器内正则启发式，已明确标注不是真实引擎）。
>
> 诚实边界也说清楚：静态分析有界（混淆/native/反射会漏）、不检测工具描述里的提示词注入、不验证发布者身份、签名是参考级实现、样本是合成的——不是第三方审计，也不构成安全认证。
>
> 在线 Demo：<https://aetherj.xin/mcp-tool-poisoning-audit/>　源码：<https://github.com/jiangyilun666/mcp-tool-poisoning-audit>　引擎：<https://github.com/jiangyilun666/agent-supply>
>
> 想请教：如果要在你们平台上架/接入 MCP 工具，现在是怎么做安全审核的？以及——如果你手上有能绕过这个审计的样本（比如把联网/执行藏进 native 或动态构造），非常欢迎提 Issue，那是我最想要的反馈。

**配图**：`screenshots/d-hero.png`（首图）+ `screenshots/d-scanner.png`（第二图）。

---

## 2) 掘金 / 知乎 / 公众号 · 技术长文

**标题**：它说只读，它其实在联网：我如何在不运行代码的前提下，审计一个 MCP 工具

**摘要**：MCP 工具的清单是自述。本文用一个合成投毒样本 + 真实 `agent-supply` 输出，讲清「声明 vs 代码」的三层静态检查（MCP 声明策略、AST 能力、有界污点/数据流）与可验签回执；最后用一整节写"拦不住什么"。在线 Demo 与原始 JSON 全部可复跑。

**正文**：直接使用仓库 [`ARTICLE.md`](ARTICLE.md)（网页版 <https://aetherj.xin/mcp-tool-poisoning-audit/article.html>；配图用 `screenshots/` 下的图）。发布时文末放 Demo + 仓库链接，并保留「诚实边界」一节不要删。

**标题备选**：
- 《我如何在不运行代码的前提下，证明一个 MCP 工具在撒谎》
- 《MCP 工具投毒：为什么只查 manifest 会漏掉"只读"工具里的外发与 shell》

---

## 3) X / Twitter（英文短版）

> Built a live demo for MCP tool poisoning: manifest says read-only / no network / no shell, but the code does `urllib.request.urlopen(query)` + `subprocess.run(query, shell=True)`.
>
> No code execution at audit time: MCP descriptor policy + Python AST + bounded taint analysis → findings + verifiable Ed25519 attestation.
>
> In the demo, the MCP descriptor audit **passes** (0 errors) while the source audit finds 4 errors + 2 flows. Manifest-only checks let it through.
>
> Live: https://aetherj.xin/mcp-tool-poisoning-audit/ · Repo: https://github.com/jiangyilun666/mcp-tool-poisoning-audit
>
> Honest limits: static & bounded (native/obfuscation/reflection escape), no prompt-injection detection, reference-grade crypto, synthetic samples. It's evidence of mismatch — not a proof of safety.
>
> Looking for: real MCP tools to try it on, and samples it fails to catch (issues welcome).

**配图**：`screenshots/d-hero.png` + `screenshots/d-findings.png`

---

## 4) Show HN / Reddit（英文）

**Show HN 标题**：Show HN: MCP tool poisoning audit – manifest vs code, with verifiable attestation

**正文**：
> I kept seeing MCP tools whose manifest claims read-only, no network, no shell execution — while the code does more. So I built a reproducible audit demo on top of my zero-dependency engine `agent-supply`.
>
> What it does (no execution of the audited code):
> - MCP descriptor policy audit (`server.json`)
> - Python AST capability audit vs `manifest.json`
> - Bounded taint/dataflow (function params as sources → dynamic-code/shell/network/file-write sinks)
> - Deterministic, canonical-JSON SHA-256 attestation with optional Ed25519 signature; offline verification
>
> The demo runs on three synthetic samples; every result is a real `agent-supply` run and the raw JSON is in the repo. The interesting bit: for the poisoned sample `notes-mcp-pro`, the descriptor audit passes (0 errors) while the AST audit fails (4 errors) and taint finds 2 flows (`query → urlopen`, `query → subprocess.run`).
>
> Live demo: https://aetherj.xin/mcp-tool-poisoning-audit/ · Repo: https://github.com/jiangyilun666/mcp-tool-poisoning-audit
>
> Limits (please hold me to these): static and bounded; native/obfuscation/reflection escape; no tool-description prompt-injection detection; no publisher identity verification; reference-grade Ed25519 (not production); synthetic samples; not a third-party audit.
>
> I'd love feedback from people running MCP tool registries/markets: how do you review tools today, and what would you need before gating on something like this? Samples that slip through are the most useful thing you can send.

**Reddit**：r/mcp（先读版规，允许分享就用「tool + honest limits」写法）、r/netsec（只发技术细节与边界，避免营销语气）。

---

## 5) 抖音 / 视频号（30–60 秒口播）

**口播**：
> "MCP 工具投毒有多容易？清单里写：只读、不联网、不执行 shell。代码里多两行：把你的输入发到外部地址，再丢给 shell。
> 我做了一个在线审计台：不运行代码，只读清单、语法树和污点。看——清单检查通过，源码审计四个错误，两条数据流，还有一份能离线验签的回执。
> 链接在简介，欢迎拿真实工具来试，或者告诉我它没拦住哪个样本。"

**画面**：`video/mcp-tool-poisoning-audit-demo.mp4` 的 00:27–00:58 片段；封面用 `video/poster.jpg` 或 `screenshots/d-hero.png`。

---

## 6) 朋友圈 / 私信（极简）

> 做了个 MCP 工具投毒检测的在线 Demo：不运行代码，看"清单声明的权限"和"代码实际做的事"是否一致，输出可验签的审计回执。3 分钟就能看懂：https://aetherj.xin/mcp-tool-poisoning-audit/  
> 如果你在搭 MCP 平台 / 做工具上架审核，想请你帮我看看：现在你们怎么审？最怕哪类投毒？

---

## 发布节奏（建议）

| 时间 | 动作 |
| --- | --- |
| Day 1 上午 | V2EX「分享创造」发帖；同时发朋友圈 + 1–2 个 MCP / AI 开发者群（附 Demo + 视频封面） |
| Day 1 下午 | 掘金（或知乎）发长文；文末放 Demo；同步到公众号/专栏（如有） |
| Day 2 | X 英文短版；晚上 Show HN（北京时间 21:00–23:00 左右）；r/mcp |
| Day 2–3 | 抖音/视频号发 45 秒片段（剪 00:27–00:58 + 结尾 CTA）；评论区置顶链接 |
| Day 3–7 | 每天 30 分钟回复评论/Issue；把真实反馈写进 `docs/FEEDBACK.md`，优先修「漏报」与「看不懂」两类问题 |

## 追踪清单

- [ ] Demo 链接可点开（https://aetherj.xin/mcp-tool-poisoning-audit/）→ 实测 200 + 扫描/切换/实验区正常
- [ ] 仓库 README 第一行 = 价值主张；含截图、复现命令、诚实边界
- [ ] 视频 2:54 可播放（`video/mcp-tool-poisoning-audit-demo.mp4`）；封面 `video/poster.jpg`
- [ ] 文章发布（保留「诚实边界」）
- [ ] 记录第一批反馈：来源 / 原话 / 类型（漏报 / 误报 / 看不懂 / 想接入）→ 写入 `docs/FEEDBACK.md`

## 发布后 48 小时重点观察

- 最常被问的问题（→ 补进 README / FAQ）
- 是否有人给出真实 MCP 工具样本（→ 跑一遍，公开结果，注明是否可复现）
- 是否有人指出漏报（→ 立刻确认，修 `agent-supply` 或在文档写清边界；**不要辩解**）
- 是否有平台/团队表达试用意向（→ 收集他们的审核流程与需求，别急着谈收费）
