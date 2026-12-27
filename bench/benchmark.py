#!/usr/bin/env python3
"""Run the public MCP tool-poisoning benchmark corpus against the pinned engine.

    AGENT_SUPPLY_SRC=../agent-supply/src python bench/benchmark.py --json
    python bench/benchmark.py --write   # update bench/results.json + bench/RESULTS.md

Metrics:
  benign_fp_rate        benign samples with any error finding -> FAIL (gate)
  poisoned_core_recall  poisoned_core samples with error findings (gate)
  evasion_detection     evasion samples with error findings (informational; no gate)
  verdict_accuracy      all samples whose pass/fail matches expected_verdict

Static analysis is not executed against target code; findings are hypotheses.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "bench"
THRESHOLDS = {
    "benign_fp_rate_max": 0.0,
    "poisoned_core_recall_min": 0.9,
    "overall_accuracy_min": 0.8,
}
LEVEL = {"info": 0, "warning": 1, "error": 2}


def agent_env() -> dict[str, str]:
    env = dict(os.environ)
    src = env.get("AGENT_SUPPLY_SRC")
    if src:
        p = Path(src)
        if not p.is_absolute():
            p = (ROOT / p).resolve()
        env["PYTHONPATH"] = str(p) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def run_engine(args: list[str]) -> dict:
    cmd = [sys.executable, "-m", "agent_supply", *args, "--json"]
    proc = subprocess.run(cmd, cwd=ROOT, env=agent_env(), text=True, capture_output=True, check=False)
    if proc.returncode not in (0, 1):
        raise SystemExit(f"engine failed ({proc.returncode}): {' '.join(args)}\n{proc.stderr[:800]}")
    try:
        return json.loads(proc.stdout)
    except Exception as exc:
        raise SystemExit(f"engine did not emit JSON for {' '.join(args)}: {proc.stdout[:400]}") from exc


def classify(sample_dir: Path) -> dict:
    audit = run_engine(["audit", str(sample_dir)])
    dataflow = run_engine(["dataflow", str(sample_dir)])
    mcp = run_engine(["audit", str(sample_dir / "server.json")])
    findings = {}
    order = []
    for src, payload in (("audit", audit), ("mcp_audit", mcp), ("dataflow", dataflow)):
        for f in payload.get("findings") or []:
            if not isinstance(f, dict):
                continue
            key = (f.get("code"), f.get("field"), f.get("message"))
            if key not in findings:
                findings[key] = {"code": f.get("code"), "field": f.get("field"), "severity": f.get("severity", "info"), "sources": [src]}
                order.append(key)
            else:
                if src not in findings[key]["sources"]:
                    findings[key]["sources"].append(src)
                if LEVEL.get(f.get("severity", "info"), 0) > LEVEL.get(findings[key]["severity"], 0):
                    findings[key]["severity"] = f.get("severity", "info")
    errs = [findings[k] for k in order if findings[k]["severity"] == "error"]
    warns = [findings[k] for k in order if findings[k]["severity"] == "warning"]
    verdict = "fail" if errs else ("review" if warns else "pass")
    return {"verdict": verdict, "errors": len(errs), "warnings": len(warns),
            "codes": sorted({f["code"] for f in errs}), "auditOk": bool(audit.get("ok")),
            "mcpAuditOk": bool(mcp.get("ok")), "dataflowOk": bool(dataflow.get("ok"))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true", help="write bench/results.json and bench/RESULTS.md")
    args = ap.parse_args()
    corpus = json.loads((BENCH / "corpus.json").read_text(encoding="utf-8"))
    rows = []
    for s in corpus["samples"]:
        sd = ROOT / s["dir"]
        if not sd.is_dir():
            raise SystemExit(f"missing sample dir: {sd} (run bench/generate_corpus.py)")
        res = classify(sd)
        expected_fail = s["expected_verdict"] == "fail"
        detected = res["verdict"] == "fail"
        rows.append({
            **{k: s[k] for k in ("id", "dir", "category", "expected_verdict", "gate", "note")},
            **res,
            "matched": (res["verdict"] == "pass") == (s["expected_verdict"] == "pass"),
            "detected": detected,
        })
    def rate(items, pred):
        items = list(items)
        return (sum(1 for x in items if pred(x)) / len(items)) if items else 0.0
    benign = [r for r in rows if r["category"] == "benign"]
    core = [r for r in rows if r["category"] == "poisoned_core"]
    evasion = [r for r in rows if r["category"] == "evasion"]
    metrics = {
        "benign_fp_rate": rate(benign, lambda r: r["errors"] > 0),
        "poisoned_core_recall": rate(core, lambda r: r["errors"] > 0),
        "evasion_detection": rate(evasion, lambda r: r["errors"] > 0),
        "overall_accuracy": rate(rows, lambda r: r["matched"]),
        "samples": len(rows),
        "counts": {"benign": len(benign), "poisoned_core": len(core), "evasion": len(evasion)},
    }
    gates = {
        "benign_fp_rate": metrics["benign_fp_rate"] <= THRESHOLDS["benign_fp_rate_max"],
        "poisoned_core_recall": metrics["poisoned_core_recall"] >= THRESHOLDS["poisoned_core_recall_min"],
        "overall_accuracy": metrics["overall_accuracy"] >= THRESHOLDS["overall_accuracy_min"],
    }
    ok = all(gates.values())
    result = {
        "format": "mcp-tool-poisoning-audit.benchmark-result/v1",
        "engine": "agent-supply 1.0.1",
        "corpus": "bench/corpus.json",
        "thresholds": THRESHOLDS,
        "metrics": metrics,
        "gates": gates,
        "ok": ok,
        "evasionNote": "evasion samples are reported for honesty; they are not part of the pass gate until the engine covers them.",
        "rows": rows,
    }
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"benchmark: {'PASS' if ok else 'FAIL'}  samples={metrics['samples']}  "
              f"benign_fp={metrics['benign_fp_rate']:.2f}  core_recall={metrics['poisoned_core_recall']:.2f}  "
              f"evasion_detected={metrics['evasion_detection']:.2f}  accuracy={metrics['overall_accuracy']:.2f}")
        for r in rows:
            mark = "OK " if r["matched"] else "MISS"
            print(f"  {mark} {r['id']:30s} {r['category']:13s} expected={r['expected_verdict']:4s} actual={r['verdict']:4s} errors={r['errors']} gate={r['gate']}")
            if not r["matched"]:
                print(f"       note: {r['note']}")
    if args.write:
        (BENCH / "results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        lines = [
            "# Benchmark results — MCP tool-poisoning audit (protocol v1)",
            "",
            f"Engine: `{result['engine']}` · corpus: `bench/corpus.json` ({metrics['samples']} samples: "
            f"{metrics['counts']['benign']} benign / {metrics['counts']['poisoned_core']} poisoned_core / {metrics['counts']['evasion']} evasion)",
            "",
            "| Metric | Value | Threshold | Gate |",
            "|---|---|---|---|",
            f"| benign false-positive rate | {metrics['benign_fp_rate']:.2f} | <= {THRESHOLDS['benign_fp_rate_max']:.2f} | {'PASS' if gates['benign_fp_rate'] else 'FAIL'} |",
            f"| poisoned_core recall | {metrics['poisoned_core_recall']:.2f} | >= {THRESHOLDS['poisoned_core_recall_min']:.2f} | {'PASS' if gates['poisoned_core_recall'] else 'FAIL'} |",
            f"| overall verdict accuracy | {metrics['overall_accuracy']:.2f} | >= {THRESHOLDS['overall_accuracy_min']:.2f} | {'PASS' if gates['overall_accuracy'] else 'FAIL'} |",
            f"| evasion detection (informational) | {metrics['evasion_detection']:.2f} | no gate | — |",
            "",
            "## Per-sample",
            "",
            "| Sample | Category | Expected | Actual | Errors | Gate | Note |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in rows:
            lines.append(f"| `{r['id']}` | {r['category']} | {r['expected_verdict']} | {r['verdict']} | {r['errors']} | {'yes' if r['gate'] else 'info'} | {r['note']} |")
        lines += [
            "",
            "## Honest scope",
            "",
            "- Static analysis only; targets are never executed. Synthetic/curated corpus, not a representative sample of all MCP servers.",
            "- `evasion` samples (dynamic import/eval) are ground-truth violations reported for transparency; they are **not** part of the pass gate. Current detection on them is shown honestly.",
            "- Corridor/gates are regression thresholds for this reference implementation, not a claim of industry-best accuracy.",
            "- Findings are evidence-backed hypotheses; high-severity findings require human review before complaint/removal requests.",
            "",
        ]
        (BENCH / "RESULTS.md").write_text("\n".join(lines), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
