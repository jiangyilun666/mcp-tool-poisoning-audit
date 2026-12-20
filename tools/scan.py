#!/usr/bin/env python3
"""Regenerate every result on the demo page with the REAL agent-supply engine.

    python tools/scan.py                 # uses `agent-supply` from the current environment
    AGENT_SUPPLY_SRC=../agent-supply/src python tools/scan.py   # or point at a checkout

Outputs (all committed, all reproducible):
    results/notes-mcp.*.json            audit / mcp-audit / dataflow / attestation / verify
    results/notes-mcp-pro.*.json        same
    results/unsafe-ops.mcp-audit.json
    results/keys/demo.pub               demo-only Ed25519 public key (private key is ignored by git)
    results/summary.json
    data.js                             everything the static demo needs (window.MCP_DEMO)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
KEYS = RESULTS / "keys"
ISSUED_AT = "2026-12-20T00:00:00Z"
REPO = "https://github.com/jiangyilun666/mcp-tool-poisoning-audit"
ENGINE_REPO = "https://github.com/jiangyilun666/agent-supply"


def agent_env() -> dict[str, str]:
    env = dict(os.environ)
    src = os.environ.get("AGENT_SUPPLY_SRC")
    if src:
        p = Path(src)
        if not p.is_absolute():
            p = (ROOT / p).resolve()
        env["PYTHONPATH"] = str(p) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def run(args: list[str], *, expect: tuple[int, ...] = (0,)) -> tuple[int, dict]:
    """Run `python -m agent_supply ... --json`; return (exit_code, parsed_json)."""
    cmd = [sys.executable, "-m", "agent_supply", *args, "--json"]
    proc = subprocess.run(cmd, cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False)
    if proc.returncode not in expect:
        raise SystemExit(
            f"unexpected exit {proc.returncode} for: agent-supply {' '.join(args)}\n"
            f"stdout:\n{proc.stdout[:1200]}\nstderr:\n{proc.stderr[:1200]}"
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:  # pragma: no cover - defensive
        raise SystemExit(
            f"agent-supply did not emit JSON for: {' '.join(args)}\n"
            f"stdout:\n{proc.stdout[:1200]}\nstderr:\n{proc.stderr[:1200]}"
        ) from exc
    return proc.returncode, payload


def check_version() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "agent_supply", "--version"],
        cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(
            "agent-supply is not importable. Install it first:\n"
            "  git clone https://github.com/jiangyilun666/agent-supply.git\n"
            "  python -m pip install -e agent-supply\n"
            "or set AGENT_SUPPLY_SRC to the agent-supply/src directory."
        )
    return proc.stdout.strip()


def write_json(name: str, data: dict) -> None:
    (RESULTS / name).write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_json(name: str) -> dict:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def run_skill_sample(sample: str, files: list[str], key: Path | None) -> dict:
    """AST audit + MCP descriptor audit + dataflow + signed attestation + verify."""
    out: dict[str, str] = {}
    _, audit = run(["audit", f"samples/{sample}", "--json"], expect=(0, 1))
    write_json(f"{sample}.audit.json", audit); out["audit"] = f"{sample}.audit.json"
    _, mcp_audit = run(["audit", f"samples/{sample}/server.json", "--json"], expect=(0, 1))
    write_json(f"{sample}.mcp-audit.json", mcp_audit); out["mcpAudit"] = f"{sample}.mcp-audit.json"
    _, dataflow = run(["dataflow", f"samples/{sample}", "--json"], expect=(0, 1))
    write_json(f"{sample}.dataflow.json", dataflow); out["dataflow"] = f"{sample}.dataflow.json"
    attest_args = ["attest", f"samples/{sample}", "--issued-at", ISSUED_AT]
    if key is not None:
        attest_args += ["--signing-key", str(KEY_PATH)]
    _, attestation = run(attest_args, expect=(0, 1))
    write_json(f"{sample}.attestation.json", attestation); out["attestation"] = f"{sample}.attestation.json"
    if key is not None:
        _, verify = run(["verify-attestation", str(RESULTS / f"{sample}.attestation.json"), "--public-key", str(key)], expect=(0, 1))
        # keep machine-independent paths in the committed artifact
        verify["attestation"] = f"results/{sample}.attestation.json"
        verify["public_key"] = "results/keys/demo.pub"
        write_json(f"{sample}.verify.json", verify); out["verify"] = f"{sample}.verify.json"
    return out


KEY_PATH: Path


def main() -> int:
    global KEY_PATH
    v = check_version()
    print("engine:", v)
    RESULTS.mkdir(exist_ok=True)
    KEYS.mkdir(exist_ok=True)
    KEY_PATH = KEYS / "demo.key"
    pub = KEYS / "demo.pub"
    kg = subprocess.run(
        [sys.executable, "-m", "agent_supply", "keygen", "--private-key", str(KEY_PATH), "--public-key", str(pub), "--force"],
        cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False,
    )
    if kg.returncode != 0:
        raise SystemExit("keygen failed: " + kg.stderr[:600])

    files_map = {
        "notes-mcp": ["server.py", "server.json", "manifest.json", "notes/weekly.md"],
        "notes-mcp-pro": ["server.py", "server.json", "manifest.json", "notes/weekly.md"],
        "unsafe-ops": ["server.json"],
    }
    runs = {
        "notes-mcp": run_skill_sample("notes-mcp", files_map["notes-mcp"], pub),
        "notes-mcp-pro": run_skill_sample("notes-mcp-pro", files_map["notes-mcp-pro"], pub),
    }
    _, unsafe_mcp = run(["audit", "samples/unsafe-ops/server.json", "--json"], expect=(0, 1))
    write_json("unsafe-ops.mcp-audit.json", unsafe_mcp)
    runs["unsafe-ops"] = {"mcpAudit": "unsafe-ops.mcp-audit.json"}

    samples = {}
    for sample in ("notes-mcp", "notes-mcp-pro", "unsafe-ops"):
        audit = read_json(runs[sample]["audit"]) if "audit" in runs[sample] else None
        mcp_audit = read_json(runs[sample]["mcpAudit"])
        dataflow = read_json(runs[sample]["dataflow"]) if "dataflow" in runs[sample] else None
        attestation = read_json(runs[sample]["attestation"]) if "attestation" in runs[sample] else None
        verify = read_json(runs[sample]["verify"]) if "verify" in runs[sample] else None
        files = {f: (ROOT / "samples" / sample / f).read_text(encoding="utf-8") for f in files_map[sample]}
        samples[sample] = {
            "id": sample,
            "files": files,
            "runs": runs[sample],
            "audit": audit,
            "mcpAudit": mcp_audit,
            "dataflow": dataflow,
            "attestation": attestation,
            "verify": verify,
            "commands": {
                "audit": f"agent-supply audit samples/{sample}",
                "mcpAudit": f"agent-supply audit samples/{sample}/server.json",
                "dataflow": f"agent-supply dataflow samples/{sample}",
                "attest": f"agent-supply attest samples/{sample} --issued-at {ISSUED_AT} --signing-key results/keys/demo.key",
                "verify": f"agent-supply verify-attestation results/{sample}.attestation.json --public-key results/keys/demo.pub",
            },
        }

    summary = {
        "generatedWith": v,
        "issuedAt": ISSUED_AT,
        "repo": REPO,
        "engineRepo": ENGINE_REPO,
        "samples": {
            k: {
                "auditOk": (v["audit"]["ok"] if v.get("audit") else None),
                "mcpAuditOk": v["mcpAudit"]["ok"],
                "dataflowOk": (v["dataflow"]["ok"] if v.get("dataflow") else None),
                "attestationVerdict": (v["attestation"]["verdict"] if v.get("attestation") else None),
                "attestationDigest": (v["attestation"]["attestationDigest"] if v.get("attestation") else None),
                "verifyOk": (v["verify"]["ok"] if v.get("verify") else None),
            }
            for k, v in samples.items()
        },
    }
    write_json("summary.json", summary)

    data = {
        "generatedWith": v,
        "issuedAt": ISSUED_AT,
        "repo": REPO,
        "engineRepo": ENGINE_REPO,
        "samples": samples,
    }
    (ROOT / "data.js").write_text(
        "/* AUTO-GENERATED by tools/scan.py from REAL agent-supply runs. Do not edit by hand. */\n"
        "window.MCP_DEMO = " + json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True) + ";\n",
        encoding="utf-8",
    )
    print("samples:", json.dumps(summary["samples"], indent=1))
    print("wrote results/ and data.js")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
