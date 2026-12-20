# 3 分钟演示视频

**文件**：`mcp-tool-poisoning-audit-demo.mp4` — 1920×1080 · 15 fps · H.264 High / AAC 192k · **2:54（173.6s）** · 约 15 MB  
**封面**：`poster.jpg`（视频第 34 秒，投毒样本的真实扫描结果）

> 这是一段**真实录屏**：用无头 Edge 打开线上 Demo（<https://aetherj.xin/mcp-tool-poisoning-audit/>），实时执行滚动 / 点击，CDP screencast 抓帧后与配音对齐合成；页面里展示的扫描结果、attestation、digest 都来自真实 `agent-supply 1.0.0` 运行，不是动画伪造。  
> **旁白**是 Windows SAPI 中文语音（Microsoft Huihui）合成的；**配乐**由 `make_audio.py` 用 numpy 纯合成（无第三方素材 / 无版权音乐）；**字幕**由旁白文本生成并烧录。

## 章节

| 时间 | 内容 |
| --- | --- |
| 00:00–00:14 | 开场：它说只读，它其实在联网；MCP 工具投毒 = 声明与行为不一致 |
| 00:14–00:27 | 我是 Aether_J；Demo 不运行被审计代码；真实引擎 agent-supply 1.0.0；结果可复现 |
| 00:27–00:40 | 投毒样本 `notes-mcp-pro`：声明只读/无网络/无 shell；MCP 声明审计 **PASS**，只查清单会放行 |
| 00:40–00:58 | 真正证据：AST 4 errors + 2 条污点数据流（`query → urlopen`、`query → subprocess.run`）；代码从未执行 |
| 00:58–01:10 | 安全对照 `notes-mcp`：声明与代码一致 → PASS；两层必须一起看 |
| 01:10–01:24 | `unsafe-ops`：声明层违规（shell 无输入约束 / env 未标注 / 写 `/etc/hosts` / 网络请求）→ 3 errors + 1 warning |
| 01:24–01:40 | 可验证回执：文件 SHA-256、canonical JSON、attestationDigest、Ed25519 签名、离线验签；签名 ≠ 工具安全 |
| 01:40–01:54 | 浏览器内启发式实验区：明显标注「非真实引擎」；改声明/勾权限，看是否一致；代码不上传 |
| 01:54–02:09 | 覆盖/不覆盖：声明 vs 代码、声明本身危险；不覆盖提示词注入、业务后门；仿冒包在 audit-deps |
| 02:09–02:27 | 诚实边界：静态有界、污点非证明、不验证发布者、参考级签名、合成样本、不是认证 |
| 02:27–02:37 | 用法：市场/平台上架前、CI 退出码门禁、作者自检、研究者找漏报；命令可复跑 |
| 02:37–02:54 | 结束：要的不是 star，而是「它没拦住的样本」；仓库 / Demo / 长文 / 引擎链接 |

字幕另存为 `captions.srt`（可上传到视频平台做 CC 字幕）。

## 怎么复现这条视频

环境：Windows（Microsoft Huihui 中文语音）、Python 3.11 + numpy、Node 24 + Playwright-core（工作区 `cassell-era` 内）、Edge、ffmpeg。

```bash
cd video
# 1) 合成旁白（12 段，rate=6，约 165s）
powershell -NoProfile -ExecutionPolicy Bypass -File make_tts.ps1 -Manifest segments.json -OutDir tts -Rate 6
# 2) 生成时间轴 / 配乐 / 字幕（audio.wav、timeline.json、captions.srt、captions.ass）
python - <<'PY'
import json, wave
segs = json.load(open("segments.json", encoding="utf-8"))
lead, gap, tail = 1.2, 0.55, 2.4
t = lead; rows = []
for s in segs:
    w = wave.open(f"tts/{s['id']}.wav", "rb"); d = w.getnframes() / w.getframerate(); w.close()
    rows.append({"id": s["id"], "action": s["action"], "text": s["text"], "start": round(t, 3), "dur": round(d, 3), "end": round(t + d, 3)})
    t += d + gap
json.dump({"lead": lead, "gap": gap, "tail": tail, "fps": 15, "total": round(t - gap + tail, 2), "segments": rows}, open("timeline.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
PY
python make_audio.py
# 3) 实时录屏（约 3 分钟；抓帧到 raw/ 与 rec.json）
node capture.mjs
# 4) 按 15 fps 选帧（raw → sel），再用 ffmpeg 合成（烧录字幕 + 混音）
python - <<'PY'
import json, os, shutil, wave
from pathlib import Path
rec = json.load(open("rec.json", encoding="utf-8")); tl = json.load(open("timeline.json", encoding="utf-8"))
t0, frames = rec["t0"], rec["frames"]
w = wave.open("audio.wav", "rb"); total = w.getnframes() / w.getframerate(); w.close()
fps = 15; n = int(round(total * fps)); sel = Path("sel"); shutil.rmtree(sel, ignore_errors=True); sel.mkdir()
rels = [(f["ts"] - t0, f["file"]) for f in frames]; ji = 0
for k in range(n):
    t = k / fps
    while ji + 1 < len(rels) and rels[ji + 1][0] <= t: ji += 1
    src = Path("raw") / rels[ji][1]; dst = sel / f"f_{k:05d}.jpg"
    try: os.link(src, dst)
    except Exception: shutil.copyfile(src, dst)
PY
ffmpeg -y -framerate 15 -i sel/f_%05d.jpg -i audio.wav \
  -vf "ass=captions.ass" -c:v libx264 -preset medium -crf 20 -pix_fmt yuv420p \
  -profile:v high -level 4.2 -movflags +faststart -c:a aac -b:a 192k -ar 48000 \
  -t 173.57 mcp-tool-poisoning-audit-demo.mp4
```

中间产物（`tts/`、`raw/`、`sel/`、`audio.wav`、`rec.json`、`stills/`）不提交，`.gitignore` 已忽略。

## 诚实说明

- 旁白为 TTS 合成语音，可能有个别英文/数字读音不自然；
- 画面是真实在线 Demo 的录屏，扫描结果、digest、签名均来自真实 `agent-supply 1.0.0` 运行；
- 样本 `notes-mcp-pro` / `unsafe-ops` 是**合成的演示样本**，不是真实恶意软件；
- 本视频不构成安全认证或安全保证；工具能力与边界以 [README](../README.md)、[ARTICLE](../ARTICLE.md) 与 `agent-supply` 仓库为准。
