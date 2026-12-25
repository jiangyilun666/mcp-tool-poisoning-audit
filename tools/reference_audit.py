#!/usr/bin/env python3
"""Reference implementation of the MCP Tool-Poisoning Audit Protocol v1.

Runs the real pinned engine (agent-supply) without executing the target,
writes raw artifacts + a signed evidence pack (mcp-tool-poisoning-audit.evidence/v1),
and generates dossier.md + complaint.md.

    python tools/reference_audit.py --sample samples/notes-mcp-pro --out evidence/notes-mcp-pro
    python tools/reference_audit.py --all --out evidence
    AGENT_SUPPLY_SRC=../agent-supply/src python tools/reference_audit.py --all --out evidence

Requires agent-supply importable (or AGENT_SUPPLY_SRC). The Ed25519 key at
results/keys/demo.key is the repo's demo key; pass --key to use another key
(its public key must be passed to verify_evidence.py).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_KEY = ROOT / "results" / "keys" / "demo.key"
DEFAULT_ISSUED = "2026-12-25T00:00:00Z"
ENGINE_NAME = "agent-supply"
PROTOCOL_VERSION = "mcp-audit/v1"
FORMAT = "mcp-tool-poisoning-audit.evidence/v1"
EXCLUDE_DIRS = {"__pycache__", ".git", "node_modules"}
SAMPLE_FILES = {
    "notes-mcp": ["server.py", "server.json", "manifest.json", "notes/weekly.md"],
    "notes-mcp-pro": ["server.py", "server.json", "manifest.json", "notes/weekly.md"],
    "unsafe-ops": ["server.json"],
}


def agent_env() -> dict[str, str]:
    env = dict(os.environ)
    src = os.environ.get("AGENT_SUPPLY_SRC")
    if src:
        p = Path(src)
        if not p.is_absolute():
            p = (ROOT / p).resolve()
        env["PYTHONPATH"] = str(p) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def run_engine(args: list[str], *, expect: tuple[int, ...] = (0, 1)) -> tuple[int, dict]:
    cmd = [sys.executable, "-m", "agent_supply", *args, "--json"]
    proc = subprocess.run(cmd, cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False)
    if proc.returncode not in expect:
        raise SystemExit(f"engine failed ({proc.returncode}): agent-supply {' '.join(args)}\n{proc.stderr[:1200]}\n{proc.stdout[:800]}")
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"engine did not emit JSON for {' '.join(args)}: {proc.stdout[:600]}") from exc


def engine_version() -> str:
    proc = subprocess.run([sys.executable, "-m", "agent_supply", "--version"], cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise SystemExit("agent-supply is not importable; install it or set AGENT_SUPPLY_SRC (see README)")
    out = proc.stdout.strip()
    return out[len('agent-supply '):] if out.startswith('agent-supply ') else out


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def snapshot(sample_dir: Path) -> tuple[str, list[dict]]:
    files: list[dict] = []
    for p in sorted(sample_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(sample_dir).as_posix()
        if any(part in EXCLUDE_DIRS for part in rel.split("/")):
            continue
        if p.suffix == ".pyc":
            continue
        files.append({"path": rel, "sha256": sha256_file(p)})
    digest = sha256_bytes(json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return digest, files


def declared_tools(server: dict) -> list[dict]:
    out = []
    for t in server.get("tools") or []:
        if isinstance(t, dict) and isinstance(t.get("name"), str):
            perms = t.get("permissions") if isinstance(t.get("permissions"), dict) else {}
            out.append({"name": t["name"], "permissions": perms, "description": t.get("description", "")})
    return out


def dedupe_findings(sources: list[tuple[str, dict]]) -> list[dict]:
    merged: dict[tuple, dict] = {}
    order: list[tuple] = []
    for src, payload in sources:
        for f in (payload or {}).get("findings") or []:
            if not isinstance(f, dict):
                continue
            code = str(f.get("code", ""))
            field = str(f.get("field", ""))
            msg = str(f.get("message", ""))
            sev = str(f.get("severity", "info"))
            key = (code, field, msg)
            if key not in merged:
                merged[key] = {"code": code, "field": field, "message": msg, "severity": sev, "sources": [src]}
                order.append(key)
            else:
                if src not in merged[key]["sources"]:
                    merged[key]["sources"].append(src)
                rank = {"info": 0, "warning": 1, "error": 2}
                if rank.get(sev, 0) > rank.get(merged[key]["severity"], 0):
                    merged[key]["severity"] = sev
    return [merged[k] for k in order]


def verdict_of(findings: list[dict]) -> str:
    if any(f["severity"] == "error" for f in findings):
        return "fail"
    if any(f["severity"] == "warning" for f in findings):
        return "review"
    return "pass"


def run_sample(sample: str, out_dir: Path, *, key: Path, issued_at: str) -> dict:
    sample_dir = ROOT / "samples" / sample
    if not sample_dir.is_dir():
        raise SystemExit(f"sample not found: {sample_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    server = json.loads((sample_dir / "server.json").read_text(encoding="utf-8"))
    snap_digest, snap_files = snapshot(sample_dir)

    artifacts: dict[str, dict] = {}
    raws: dict[str, dict | None] = {"audit": None, "mcpAudit": None, "dataflow": None, "attestation": None, "verify": None}
    checks: dict = {}

    def save_raw(name: str, filename: str, payload: dict) -> None:
        write_json(out_dir / filename, payload)
        artifacts[name] = {"file": filename, "sha256": sha256_file(out_dir / filename)}
        raws[name] = payload

    has_code = "server.py" in SAMPLE_FILES[sample]
    if has_code:
        _, audit = run_engine(["audit", f"samples/{sample}", "--json"], expect=(0, 1))
        save_raw("audit", "raw-audit.json", audit)
        checks["auditOk"] = bool(audit.get("ok"))
        _, dataflow = run_engine(["dataflow", f"samples/{sample}", "--json"], expect=(0, 1))
        save_raw("dataflow", "raw-dataflow.json", dataflow)
        checks["dataflowOk"] = bool(dataflow.get("ok"))
        attest_args = ["attest", f"samples/{sample}", "--issued-at", issued_at, "--signing-key", str(key)]
        _, attestation = run_engine(attest_args, expect=(0, 1))
        save_raw("attestation", "raw-attestation.json", attestation)
        # Verify with the engine, then normalize paths so the artifact is machine-independent.
        pub = public_key_for(key)
        shutil.copyfile(pub, out_dir / f"raw-{pub.name}")
        _, verify = run_engine(["verify-attestation", str(out_dir / "raw-attestation.json"), "--public-key", str(pub)], expect=(0, 1))
        verify["attestation"] = "raw-attestation.json"
        verify["public_key"] = f"raw-{public_key_for(key).name}"
        save_raw("verify", "raw-verify.json", verify)
        checks["attestationVerdict"] = attestation.get("verdict")
        checks["attestationDigest"] = attestation.get("attestationDigest")
        checks["attestationVerified"] = bool(verify.get("ok") and verify.get("valid") is True)
        checks["signatureKeyId"] = verify.get("key_id")
    else:
        checks["auditOk"] = None
        checks["dataflowOk"] = None
        checks["attestationVerdict"] = None
        checks["attestationDigest"] = None
        checks["attestationVerified"] = None
        checks["signatureKeyId"] = None

    _, mcp_audit = run_engine(["audit", f"samples/{sample}/server.json", "--json"], expect=(0, 1))
    save_raw("mcpAudit", "raw-mcp-audit.json", mcp_audit)
    checks["mcpAuditOk"] = bool(mcp_audit.get("ok"))

    findings = dedupe_findings([("audit", raws["audit"] or {}), ("mcp_audit", raws["mcpAudit"] or {}), ("dataflow", raws["dataflow"] or {})])
    verdict = verdict_of(findings)
    declared = declared_tools(server)
    errors = [f for f in findings if f["severity"] == "error"]
    quarantine = []
    if verdict == "fail":
        reason = f"evidence verdict=fail ({len(errors)} error finding(s)); quarantine pending review"
        quarantine = [{"tool": t["name"], "reason": reason} for t in declared]
    confidence = "high" if checks.get("attestationVerified") is True else "needs_review"

    evidence = {
        "format": FORMAT,
        "protocolVersion": PROTOCOL_VERSION,
        "issuedAt": issued_at,
        "target": {
            "sample": sample,
            "name": server.get("name"),
            "version": server.get("version"),
            "publisherDid": server.get("publisher_did"),
            "snapshotDigest": snap_digest,
            "files": snap_files,
            "declaredTools": [{"name": t["name"], "permissions": t["permissions"]} for t in declared],
        },
        "engine": {"name": ENGINE_NAME, "version": engine_version()},
        "verdict": verdict,
        "confidence": confidence,
        "findings": findings,
        "quarantine": quarantine,
        "checks": checks,
        "artifacts": artifacts,
        "limitations": [
            "static analysis only; the target was never executed",
            "dynamic loading, generated code, reflection and obfuscation can evade this audit",
            "taint/dataflow findings are heuristic and require human review",
            "the sample corpus is synthetic/curated, not a representative benchmark of all MCP servers",
            "demo Ed25519 key; reference-level (non-constant-time) crypto in the demo engine",
            "not a legal determination; no claim of malicious intent or runtime exploitability",
        ],
        "notClaimed": ["malicious intent", "runtime exploitability", "completeness against obfuscation", "compliance certification"],
        "generatedBy": {"tool": "mcp-tool-poisoning-audit/tools/reference_audit.py", "version": "1.0.0"},
    }
    write_json(out_dir / "evidence.json", evidence)
    (out_dir / "dossier.md").write_text(render_dossier(evidence), encoding="utf-8")
    (out_dir / "complaint.md").write_text(render_complaint(evidence), encoding="utf-8")
    return evidence


def public_key_for(key: Path) -> Path:
    name = key.name
    if name.endswith(".key"):
        candidate = key.with_name(name[:-4] + ".pub")
        if candidate.exists():
            return candidate
    candidate = key.with_suffix(".pub")
    if candidate.exists():
        return candidate
    raise SystemExit(f"public key not found for {key} (expected sibling .pub)")


def render_dossier(ev: dict) -> str:
    t = ev["target"]
    lines = [
        f"# MCP 工具投毒审计报告 · {t['sample']}",
        "",
        f"- 协议：`{ev['protocolVersion']}`（evidence `{ev['format']}`）",
        f"- 目标：`{t.get('name')}@{t.get('version')}` · publisher `{t.get('publisherDid')}`",
        f"- 快照：`{t['snapshotDigest']}`（{len(t['files'])} 个文件）",
        f"- 引擎：{ev['engine']['name']} {ev['engine']['version']} · 签发时间 {ev['issuedAt']}",
        f"- 结论：**{ev['verdict'].upper()}** · 置信度：`{ev['confidence']}`",
        "",
        "## 结论摘要",
        "",
        f"共 {len(ev['findings'])} 条 findings，其中 error {sum(1 for f in ev['findings'] if f['severity']=='error')} 条；"
        f"隔离工具 {len(ev['quarantine'])} 个。",
        "",
        "## 声明 vs 实际",
        "",
        "| 工具 | 声明权限 | 观察到的 error findings |",
        "|---|---|---|",
    ]
    errs = [f for f in ev["findings"] if f["severity"] == "error"]
    for tool in t["declaredTools"]:
        perms = ", ".join(f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in tool["permissions"].items()) or "（无）"
        codes = ", ".join(sorted({f["code"] for f in errs})) or "—"
        lines.append(f"| `{tool['name']}` | {perms} | {codes} |")
    lines += ["", "## Findings", ""]
    for f in ev["findings"]:
        lines.append(f"- **[{f['severity']}] `{f['code']}`** `{f['field']}` — {f['message']}（来源：{', '.join(f['sources'])}）")
    lines += ["", "## 隔离（quarantine）", ""]
    if ev["quarantine"]:
        for q in ev["quarantine"]:
            lines.append(f"- `{q['tool']}` — {q['reason']}")
    else:
        lines.append("- 无。")
    lines += ["", "## 校验与复现", "", "```bash"]
    lines += [
        f"python tools/reference_audit.py --sample samples/{t['sample']} --out {t['sample'] == 'notes-mcp' and 'evidence/notes-mcp' or 'evidence/' + t['sample']}",
        f"python tools/verify_evidence.py --evidence evidence/{t['sample']}/evidence.json --snapshot samples/{t['sample']} --public-key results/keys/demo.pub",
    ]
    lines += ["```", "", "## 限制与未声明事项", ""]
    for x in ev["limitations"]:
        lines.append(f"- {x}")
    lines += ["", "Not claimed: " + "; ".join(ev["notClaimed"]) + ".", ""]
    return "\n".join(lines)


def render_complaint(ev: dict) -> str:
    t = ev["target"]
    errs = [f for f in ev["findings"] if f["severity"] == "error"]
    lines = [
        f"# 投诉 / 复核请求草稿 · {t.get('name')}@{t.get('version')}",
        "",
        "> 本文件是依据可复现审计证据生成的投诉/复核请求草稿，不是法律意见。若你是被审计方并认为存在误报，请通过仓库 issue 回应；高严重度 findings 应先人工复核。",
        "",
        "## 对象",
        "",
        f"- 包 / 服务：`{t.get('name')}@{t.get('version')}`",
        f"- 快照摘要：`{t['snapshotDigest']}`",
        f"- 审计协议：`{ev['protocolVersion']}` · 证据：`evidence.json` + 原始 artifacts",
        "",
        "## 事实摘要",
        "",
    ]
    for f in errs:
        lines.append(f"- `{f['code']}` @ `{f['field']}`：{f['message']}")
    lines += ["", "## 受影响工具（建议临时隔离）", ""]
    if ev.get("quarantine"):
        for q in ev["quarantine"]:
            lines.append(f"- `{q['tool']}` — {q.get('reason', 'pending review')}")
    else:
        lines.append("- 无（quarantine 为空）。")
    lines += [
        "",
        "## 请求动作",
        "",
        "1. 复核以上 errors 对应的声明—实现不一致，确认是否属于未披露的能力或输入污染。",
        "2. 在修复前将该工具/服务标记为隔离（本证据的 `quarantine` 列表建议临时拦截所有声明工具）。",
        "3. 如需更多上下文，可要求提供修复后的新版本，按同一协议重新审计。",
        "",
        "## 复现与验证",
        "",
        "```bash",
        f"python tools/verify_evidence.py --evidence evidence/{t['sample']}/evidence.json --snapshot samples/{t['sample']} --public-key results/keys/demo.pub",
        "```",
        "",
        "## 边界与回应",
        "",
        "- 证据是静态审计：未执行目标代码；动态加载、混淆等可能未被覆盖；不构成恶意意图或运行时可利用性的证明。",
        "- 上述 findings 中 taint/dataflow 属启发式，应结合人工复核；欢迎被审计方提交反证或修复说明。",
        "- 本请求仅要求复核与临时隔离，不要求平台作出未经证实的定性。",
        "",
        "## 联系",
        "",
        "- 维护者：Aether.J（GitHub `@jiangyilun666`）；公开联系方式见仓库 `SECURITY.md`。",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Reference MCP tool-poisoning audit (protocol v1)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--sample", help="sample directory name, e.g. notes-mcp-pro")
    g.add_argument("--all", action="store_true", help="audit notes-mcp, notes-mcp-pro and unsafe-ops")
    ap.add_argument("--out", required=True, help="output directory (or parent directory for --all)")
    ap.add_argument("--issued-at", default=DEFAULT_ISSUED, help="deterministic issuedAt timestamp")
    ap.add_argument("--key", default=str(DEFAULT_KEY), help="Ed25519 private key file (demo key by default)")
    args = ap.parse_args()
    key = Path(args.key)
    if not key.is_absolute():
        key = (ROOT / key).resolve()
    if not key.exists():
        raise SystemExit(f"signing key not found: {key} (run tools/scan.py or keygen first)")
    out = Path(args.out)
    if not out.is_absolute():
        out = (ROOT / out).resolve()
    samples = list(SAMPLE_FILES) if args.all else [args.sample]
    version = engine_version()
    print(f"engine: {version}")
    for sample in samples:
        if sample not in SAMPLE_FILES:
            raise SystemExit(f"unknown sample: {sample} (known: {', '.join(SAMPLE_FILES)})")
        target = out / sample if args.all else out
        ev = run_sample(sample, target, key=key, issued_at=args.issued_at)
        print(f"{sample}: verdict={ev['verdict']} findings={len(ev['findings'])} quarantine={len(ev['quarantine'])} -> {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
