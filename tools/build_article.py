#!/usr/bin/env python3
"""Build article.html from ARTICLE.md with a tiny, dependency-free Markdown subset.

Supported: #/##/###, paragraphs, **bold**, `code`, [text](url), <autolink>,
![alt](src), fenced code blocks, blockquotes, ordered/unordered lists, tables, ---.
"""
from __future__ import annotations

import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "ARTICLE.md"
OUT = ROOT / "article.html"


def inline(text: str) -> str:
    text = html.escape(text, quote=False)
    # protect inline code
    codes: list[str] = []

    def stash(m: re.Match[str]) -> str:
        codes.append("<code>" + m.group(1).replace("\\`", "`") + "</code>")
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", stash, text)
    # images then links
    text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", lambda m: f'<img src="{m.group(2)}" alt="{m.group(1)}" loading="lazy" />', text)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: f'<a href="{m.group(2)}" target="_blank" rel="noopener">{m.group(1)}</a>', text)
    text = re.sub(r"&lt;(https?://[^&\s<]+)&gt;", lambda m: f'<a href="{m.group(1)}" target="_blank" rel="noopener">{m.group(1)}</a>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    for i, c in enumerate(codes):
        text = text.replace(f"\x00{i}\x00", c)
    return text


def md_to_html(md: str) -> str:
    lines = md.splitlines()
    out: list[str] = []
    i = 0
    n = len(lines)
    para: list[str] = []

    def flush_para() -> None:
        nonlocal para
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para = []

    while i < n:
        line = lines[i]
        s = line.strip()
        # fenced code
        if s.startswith("```"):
            flush_para()
            lang = s[3:].strip()
            i += 1
            buf: list[str] = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i]); i += 1
            i += 1
            code = html.escape("\n".join(buf))
            out.append(f'<pre class="art-code" data-lang="{html.escape(lang)}"><code>{code}</code></pre>')
            continue
        if not s:
            flush_para(); i += 1; continue
        if s == "---":
            flush_para(); out.append("<hr />"); i += 1; continue
        # heading
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            flush_para(); lvl = len(m.group(1))
            text = inline(m.group(2))
            anchor = re.sub(r"[^\w\u4e00-\u9fff-]+", "-", m.group(2)).strip("-")[:60]
            out.append(f'<h{lvl} id="{anchor}">{text}</h{lvl}>'); i += 1; continue
        # blockquote
        if s.startswith(">"):
            flush_para()
            buf: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[i])); i += 1
            inner = md_to_html("\n".join(buf))
            out.append("<blockquote>" + inner + "</blockquote>")
            continue
        # table
        if s.startswith("|") and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|?\s*$", lines[i + 1]) and "-" in lines[i + 1]:
            flush_para()
            def cells(row: str) -> list[str]:
                return [c.strip() for c in row.strip().strip("|").split("|")]
            head = cells(lines[i]); i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(cells(lines[i])); i += 1
            t = "<div class=\"art-table\"><table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead><tbody>"
            for r in rows:
                t += "<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>"
            t += "</tbody></table></div>"
            out.append(t); continue
        # lists
        if re.match(r"^\d+\.\s+", s):
            flush_para(); items: list[str] = []
            while i < n and re.match(r"^\d+\.\s+", lines[i].strip()):
                items.append(re.sub(r"^\d+\.\s+", "", lines[i].strip())); i += 1
            out.append("<ol>" + "".join(f"<li>{inline(x)}</li>" for x in items) + "</ol>")
            continue
        if re.match(r"^[-*]\s+", s):
            flush_para(); items = []
            while i < n and re.match(r"^[-*]\s+", lines[i].strip()):
                items.append(re.sub(r"^[-*]\s+", "", lines[i].strip())); i += 1
            out.append("<ul>" + "".join(f"<li>{inline(x)}</li>" for x in items) + "</ul>")
            continue
        para.append(s); i += 1
    flush_para()
    return "\n".join(out)


TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>它说只读，它其实在联网 — MCP 工具投毒审计技术长文</title>
<meta name="description" content="不运行代码，如何审计一个 MCP 工具：声明 vs 代码、AST 能力检测、有界污点/数据流、可验签回执，以及我们拦不住什么。" />
<meta name="theme-color" content="#050607" />
<link rel="canonical" href="https://aetherj.xin/mcp-tool-poisoning-audit/article.html" />
<meta property="og:url" content="https://aetherj.xin/mcp-tool-poisoning-audit/article.html" />
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23050607'/%3E%3Cpath d='M32 12 52 22v20L32 52 12 42V22z' fill='none' stroke='%239fe6ff' stroke-width='3'/%3E%3Ccircle cx='32' cy='32' r='6' fill='%23ff8f86'/%3E%3C/svg%3E" />
<link rel="stylesheet" href="style.css" />
</head>
<body class="article-page">
<a class="skip" href="#article">跳到正文</a>
<header class="top">
  <a class="brand" href="index.html"><i></i><span>MCP · POISONING AUDIT</span></a>
  <nav class="nav">
    <a href="index.html">在线审计台</a>
    <a href="index.html#lab">自己试试</a>
    <a href="index.html#limits">诚实边界</a>
    <a href="article.html" aria-current="page">技术长文</a>
    <a class="gh" href="https://github.com/jiangyilun666/mcp-tool-poisoning-audit" target="_blank" rel="noopener">GitHub ↗</a>
  </nav>
</header>
<main class="art-wrap">
  <div class="art-back"><a href="index.html">← 回到在线审计台</a><span>·</span><a href="https://github.com/jiangyilun666/mcp-tool-poisoning-audit" target="_blank" rel="noopener">仓库源码</a></div>
  <article id="article" class="art">
__CONTENT__
  </article>
  <div class="art-cta">
    <h3>拿一个真实的 MCP 工具包来试。</h3>
    <p>Demo 的结果、样本、原始 JSON 与验签命令都在仓库里；发现它没拦住的样本，欢迎提 Issue。</p>
    <div class="hero-cta center">
      <a class="btn primary" href="index.html#scanner">打开在线审计台 →</a>
      <a class="btn" href="https://github.com/jiangyilun666/mcp-tool-poisoning-audit" target="_blank" rel="noopener">GitHub 仓库 ↗</a>
    </div>
  </div>
</main>
<footer class="foot">
  <div class="wrap foot-in">
    <div><b>MCP 工具投毒检测 · mcp-tool-poisoning-audit</b><span>样本 + 真实 agent-supply 输出 + 静态交互前端；MIT License。</span></div>
    <div class="foot-links"><a href="index.html">在线 Demo</a><a href="https://github.com/jiangyilun666/agent-supply" target="_blank" rel="noopener">agent-supply</a><a href="https://aetherj.xin/" target="_blank" rel="noopener">aetherj.xin</a></div>
    <div class="foot-credit">开发者 <b>Aether_J</b> · 抖音号 <b>78360838791</b> · GitHub <a href="https://github.com/jiangyilun666" target="_blank" rel="noopener">github.com/jiangyilun666</a></div>
  </div>
</footer>
</body>
</html>
"""


def main() -> int:
    body = md_to_html(SRC.read_text(encoding="utf-8"))
    OUT.write_text(TEMPLATE.replace("__CONTENT__", body), encoding="utf-8")
    print("wrote", OUT.name, len(body), "bytes of html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
