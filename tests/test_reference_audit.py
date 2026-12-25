"""Tests for the reference implementation (protocol v1).

Run with the engine source available:
    AGENT_SUPPLY_SRC=../agent-supply/src python -m unittest discover -s tests -v
Tests skip cleanly when agent-supply is not importable.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import verify_evidence as ve  # noqa: E402


def engine_ok() -> bool:
    env = dict(os.environ)
    src = env.get("AGENT_SUPPLY_SRC")
    if src:
        p = Path(src)
        if not p.is_absolute():
            p = (ROOT / p).resolve()
        env["PYTHONPATH"] = str(p) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run([sys.executable, "-m", "agent_supply", "--version"], cwd=ROOT, env=env, capture_output=True, text=True)
    return r.returncode == 0


ENGINE = engine_ok()
KEY = ROOT / "results" / "keys" / "demo.pub"


class EvidenceTests(unittest.TestCase):
    def test_committed_evidence_packs_verify(self):
        for sample in ("notes-mcp", "notes-mcp-pro", "unsafe-ops"):
            ev = ROOT / "evidence" / sample / "evidence.json"
            self.assertTrue(ev.is_file(), ev)
            res = ve.verify(ev, snapshot_dir=ROOT / "samples" / sample, public_key=KEY if sample != "unsafe-ops" else None)
            self.assertTrue(res["ok"], json.dumps(res["errors"], ensure_ascii=False))
            self.assertEqual(res["summary"]["verdict"], "pass" if sample == "notes-mcp" else "fail")
            if sample != "unsafe-ops":
                self.assertEqual(res["checks"]["attestation"], True if ENGINE else "not_checked")

    def test_wrong_snapshot_is_rejected(self):
        res = ve.verify(ROOT / "evidence/notes-mcp/evidence.json", snapshot_dir=ROOT / "samples/notes-mcp-pro", public_key=KEY)
        self.assertFalse(res["ok"])
        self.assertTrue(any(e["code"] == "E_SNAPSHOT" for e in res["errors"]))

    def test_tampered_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src = ROOT / "evidence/notes-mcp-pro"
            for f in src.iterdir():
                shutil.copy2(f, d / f.name)
            raw = d / "raw-audit.json"
            raw.write_text(raw.read_text(encoding="utf-8") + " ", encoding="utf-8")
            res = ve.verify(d / "evidence.json", snapshot_dir=ROOT / "samples/notes-mcp-pro", public_key=KEY)
            self.assertFalse(res["ok"])
            self.assertTrue(any(e["code"] == "E_ARTIFACTS" for e in res["errors"]))

    def test_findings_quarantine_verdict_inconsistency_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src = ROOT / "evidence/notes-mcp-pro"
            for f in src.iterdir():
                shutil.copy2(f, d / f.name)
            ev = json.loads((d / "evidence.json").read_text(encoding="utf-8"))
            ev["quarantine"] = []
            (d / "evidence.json").write_text(json.dumps(ev), encoding="utf-8")
            res = ve.verify(d / "evidence.json", snapshot_dir=ROOT / "samples/notes-mcp-pro", public_key=KEY)
            self.assertFalse(res["ok"])
            self.assertTrue(any(e["code"] == "E_QUARANTINE" for e in res["errors"]))


@unittest.skipUnless(ENGINE, "agent-supply engine not importable (set AGENT_SUPPLY_SRC)")
class ReferenceRunnerTests(unittest.TestCase):
    def test_reference_runner_is_deterministic_and_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a"
            b = Path(td) / "b"
            env = dict(os.environ)
            src = env.get("AGENT_SUPPLY_SRC")
            if src:
                p = Path(src)
                if not p.is_absolute():
                    p = (ROOT / p).resolve()
                env["PYTHONPATH"] = str(p) + os.pathsep + env.get("PYTHONPATH", "")
            key = ROOT / "results/keys/demo.key"
            pub = ROOT / "results/keys/demo.pub"
            if not key.exists():
                # CI has no private demo key (gitignored); generate a temporary key with the engine.
                key = Path(td) / "ci.key"
                pub = Path(td) / "ci.pub"
                kg = subprocess.run([sys.executable, "-m", "agent_supply", "keygen", "--private-key", str(key), "--public-key", str(pub), "--force"], cwd=ROOT, env=env, capture_output=True, text=True)
                self.assertEqual(kg.returncode, 0, kg.stderr[-800:])
            for out in (a, b):
                r = subprocess.run([sys.executable, "tools/reference_audit.py", "--sample", "notes-mcp-pro", "--out", str(out), "--issued-at", "2026-12-25T00:00:00Z", "--key", str(key)], cwd=ROOT, env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr[-800:])
            ea = json.loads((a / "evidence.json").read_text(encoding="utf-8"))
            eb = json.loads((b / "evidence.json").read_text(encoding="utf-8"))
            self.assertEqual(ea["target"], eb["target"])
            self.assertEqual(ea["findings"], eb["findings"])
            self.assertEqual(ea["quarantine"], eb["quarantine"])
            self.assertEqual(ea["verdict"], "fail")
            self.assertEqual(ea["checks"]["attestationVerified"], True)
            res = ve.verify(a / "evidence.json", snapshot_dir=ROOT / "samples/notes-mcp-pro", public_key=pub)
            self.assertTrue(res["ok"], json.dumps(res["errors"], ensure_ascii=False))
            self.assertTrue((a / "dossier.md").is_file() and (a / "complaint.md").is_file())


if __name__ == "__main__":
    unittest.main()
