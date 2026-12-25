#!/usr/bin/env python3
"""Independent verifier for mcp-tool-poisoning-audit.evidence/v1 (protocol v1).

Checks:
  - evidence structure + finding/quarantine/verdict consistency;
  - artifact files exist and match recorded SHA-256;
  - snapshotDigest recomputed from --snapshot (when supplied);
  - Ed25519 attestation verified through the pinned engine (agent-supply)
    when --public-key is supplied. Without the engine it reports
    attestation "not_checked" and fails unless --allow-unverified-attestation.

    python tools/verify_evidence.py --evidence evidence/notes-mcp-pro/evidence.json \
      --snapshot samples/notes-mcp-pro --public-key results/keys/demo.pub --json

Exit 0 only when all required checks pass.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAT = "mcp-tool-poisoning-audit.evidence/v1"
PROTOCOL = "mcp-audit/v1"
EXCLUDE_DIRS = {"__pycache__", ".git", "node_modules"}


def agent_env() -> dict[str, str]:
    env = dict(os.environ)
    src = os.environ.get("AGENT_SUPPLY_SRC")
    if src:
        p = Path(src)
        if not p.is_absolute():
            p = (ROOT / p).resolve()
        env["PYTHONPATH"] = str(p) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def snapshot_digest(sample_dir: Path) -> tuple[str, list[dict]]:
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


def engine_available() -> bool:
    proc = subprocess.run([sys.executable, "-m", "agent_supply", "--version"], cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False)
    return proc.returncode == 0


def verify_attestation(attestation_path: Path, public_key: Path) -> tuple[bool, dict]:
    proc = subprocess.run(
        [sys.executable, "-m", "agent_supply", "verify-attestation", str(attestation_path), "--public-key", str(public_key), "--json"],
        cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False,
    )
    try:
        data = json.loads(proc.stdout)
    except Exception:
        data = {"ok": False, "valid": False, "error": (proc.stderr or proc.stdout)[:400]}
    return proc.returncode == 0 and bool(data.get("ok")) and data.get("valid") is True, data


def verify(evidence_path: Path, *, snapshot_dir: Path | None = None, public_key: Path | None = None, allow_unverified: bool = False) -> dict:
    errors: list[dict] = []
    checks = {"structure": False, "verdict": False, "quarantine": False, "artifacts": False, "snapshot": None, "attestation": None}
    summary: dict = {}

    def add(code: str, message: str) -> None:
        errors.append({"code": code, "message": message})

    try:
        ev = json.loads(evidence_path.read_text(encoding="utf-8"))
    except Exception as exc:
        add("E_READ", f"cannot read evidence JSON: {exc}")
        return {"ok": False, "checks": checks, "errors": errors, "summary": summary}
    if not isinstance(ev, dict):
        add("E_STRUCTURE", "evidence must be a JSON object")
        return {"ok": False, "checks": checks, "errors": errors, "summary": summary}

    if ev.get("format") != FORMAT or ev.get("protocolVersion") != PROTOCOL:
        add("E_FORMAT", f"expected format {FORMAT} and protocolVersion {PROTOCOL}")
    target = ev.get("target") if isinstance(ev.get("target"), dict) else {}
    if not isinstance(target.get("sample"), str) or not isinstance(target.get("snapshotDigest"), str) or not isinstance(target.get("declaredTools"), list):
        add("E_TARGET", "target.sample / snapshotDigest / declaredTools are required")
    if not isinstance(ev.get("findings"), list):
        add("E_FINDINGS", "findings must be an array")
    findings = ev.get("findings") if isinstance(ev.get("findings"), list) else []
    for i, f in enumerate(findings):
        if not isinstance(f, dict) or not isinstance(f.get("code"), str) or f.get("severity") not in ("info", "warning", "error") or not isinstance(f.get("message"), str) or not isinstance(f.get("sources"), list):
            add("E_FINDINGS", f"findings[{i}] is malformed")
    if not isinstance(ev.get("quarantine"), list) or any(not isinstance(q, dict) or not isinstance(q.get("tool"), str) for q in (ev.get("quarantine") or [])):
        add("E_QUARANTINE", "quarantine must be an array of {tool, reason?}")
    if not isinstance(ev.get("artifacts"), dict):
        add("E_ARTIFACTS", "artifacts must be an object")
    if not isinstance(ev.get("limitations"), list) or not ev.get("limitations") or not isinstance(ev.get("notClaimed"), list) or not ev.get("notClaimed"):
        add("E_HONESTY", "limitations and notClaimed must be non-empty arrays")
    if not isinstance(ev.get("engine"), dict) or not isinstance(ev["engine"].get("name"), str) or not isinstance(ev["engine"].get("version"), str):
        add("E_ENGINE", "engine {name, version} is required")
    if isinstance(ev.get("issuedAt"), str) is False:
        add("E_STRUCTURE", "issuedAt must be a string")
    checks["structure"] = not any(e["code"] in ("E_FORMAT", "E_TARGET", "E_FINDINGS", "E_QUARANTINE", "E_ARTIFACTS", "E_HONESTY", "E_ENGINE", "E_STRUCTURE") for e in errors)

    # verdict consistency
    expected_verdict = "fail" if any(f.get("severity") == "error" for f in findings if isinstance(f, dict)) else ("review" if any(f.get("severity") == "warning" for f in findings if isinstance(f, dict)) else "pass")
    if ev.get("verdict") != expected_verdict:
        add("E_VERDICT", f"verdict {ev.get('verdict')!r} does not match findings ({expected_verdict})")
    else:
        checks["verdict"] = True

    # quarantine subset + duplicates
    declared = {t.get("name") for t in (target.get("declaredTools") or []) if isinstance(t, dict) and isinstance(t.get("name"), str)}
    qnames = [q.get("tool") for q in (ev.get("quarantine") or []) if isinstance(q, dict)]
    if len(qnames) != len(set(qnames)):
        add("E_QUARANTINE", "quarantine contains duplicate tools")
    unknown = [q for q in qnames if q not in declared]
    if unknown:
        add("E_QUARANTINE", f"quarantine contains undeclared tools: {unknown}")
    if ev.get("verdict") == "fail" and declared and set(qnames) != declared:
        add("E_QUARANTINE", "a fail verdict must quarantine every declared tool")
    if ev.get("verdict") != "fail" and qnames:
        add("E_QUARANTINE", "non-fail verdict must not quarantine tools")
    checks["quarantine"] = not any(e["code"] == "E_QUARANTINE" for e in errors)

    # artifacts
    art_ok = True
    base_dir = evidence_path.parent
    for name, art in (ev.get("artifacts") or {}).items():
        if not isinstance(art, dict) or not isinstance(art.get("file"), str) or not isinstance(art.get("sha256"), str):
            add("E_ARTIFACTS", f"artifact {name} is malformed"); art_ok = False; continue
        p = base_dir / art["file"]
        if not p.is_file():
            add("E_ARTIFACTS", f"artifact {name} file missing: {art['file']}"); art_ok = False; continue
        if sha256_file(p) != art["sha256"]:
            add("E_ARTIFACTS", f"artifact {name} sha256 mismatch: {art['file']}"); art_ok = False
    for required in ("mcpAudit",):
        if required not in (ev.get("artifacts") or {}):
            add("E_ARTIFACTS", f"artifact {required} is required"); art_ok = False
    checks["artifacts"] = art_ok

    # snapshot
    if snapshot_dir is not None:
        sd = snapshot_dir if snapshot_dir.is_absolute() else (ROOT / snapshot_dir)
        if not sd.is_dir():
            add("E_SNAPSHOT", f"snapshot directory not found: {sd}"); checks["snapshot"] = False
        else:
            digest, files = snapshot_digest(sd)
            if digest != target.get("snapshotDigest"):
                add("E_SNAPSHOT", "snapshotDigest does not match recomputed snapshot")
                checks["snapshot"] = False
            elif files != target.get("files"):
                add("E_SNAPSHOT", "target.files does not match recomputed file list")
                checks["snapshot"] = False
            else:
                checks["snapshot"] = True

    # attestation
    checks_att = ev.get("checks") if isinstance(ev.get("checks"), dict) else {}
    if target.get("sample") == "unsafe-ops" or checks_att.get("attestationVerified") is None:
        checks["attestation"] = "not_applicable"
        if ev.get("verdict") != "fail":
            add("E_ATTESTATION", "evidence without attestation must be fail (and needs review)")
    else:
        raw_att = (ev.get("artifacts") or {}).get("attestation", {}).get("file") if isinstance((ev.get("artifacts") or {}).get("attestation"), dict) else None
        att_path = base_dir / raw_att if raw_att else None
        if not att_path or not att_path.is_file():
            add("E_ATTESTATION", "attestation artifact missing"); checks["attestation"] = False
        elif public_key is None:
            checks["attestation"] = "not_checked"
            if not allow_unverified:
                add("E_ATTESTATION", "public key not supplied; pass --public-key (or --allow-unverified-attestation to explicitly accept unverified)")
        elif not engine_available():
            checks["attestation"] = "not_checked"
            if not allow_unverified:
                add("E_ATTESTATION", "agent-supply engine is not importable; cannot verify signature (set AGENT_SUPPLY_SRC or install it)")
        else:
            ok, vdata = verify_attestation(att_path, public_key if public_key.is_absolute() else (ROOT / public_key))
            if not ok:
                add("E_ATTESTATION", f"attestation signature verification failed: {vdata.get('reason') or vdata.get('error') or 'unknown'}")
                checks["attestation"] = False
            elif vdata.get("digest") and checks_att.get("attestationDigest") and vdata.get("digest") != checks_att.get("attestationDigest"):
                add("E_ATTESTATION", "attestation digest does not match evidence.checks.attestationDigest")
                checks["attestation"] = False
            else:
                checks["attestation"] = True
        recorded = checks_att.get("attestationVerdict")
        if recorded is not None and recorded != ev.get("verdict"):
            add("E_ATTESTATION", f"recorded attestationVerdict {recorded!r} != evidence verdict {ev.get('verdict')!r}")
        if ev.get("confidence") == "high" and checks_att.get("attestationVerified") is not True:
            add("E_CONFIDENCE", "confidence high requires a verified attestation")

    summary = {
        "sample": target.get("sample"),
        "verdict": ev.get("verdict"),
        "confidence": ev.get("confidence"),
        "findings": len(findings),
        "errors": sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == "error"),
        "quarantine": len(qnames),
        "snapshotDigest": target.get("snapshotDigest"),
        "engine": ev.get("engine"),
    }
    ok = not errors
    return {"ok": ok, "checks": checks, "errors": errors, "summary": summary}


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify an MCP tool-poisoning audit evidence pack (protocol v1)")
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--snapshot", help="target snapshot directory (recomputes snapshotDigest)")
    ap.add_argument("--public-key", help="Ed25519 public key for the attestation")
    ap.add_argument("--allow-unverified-attestation", action="store_true", help="explicitly accept unverified attestation (not for complaint use)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    ev_path = Path(args.evidence)
    if not ev_path.is_absolute():
        ev_path = (Path.cwd() / ev_path).resolve()
    res = verify(
        ev_path,
        snapshot_dir=Path(args.snapshot) if args.snapshot else None,
        public_key=Path(args.public_key) if args.public_key else None,
        allow_unverified=args.allow_unverified_attestation,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"{'VERIFIED' if res['ok'] else 'REJECTED'} — {res['summary'].get('sample')} · verdict={res['summary'].get('verdict')} · findings={res['summary'].get('findings')}")
        for k, v in res["checks"].items():
            print(f"  {k}: {v}")
        for e in res["errors"]:
            print(f"  - {e['code']}: {e['message']}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
