# Public benchmark corpus (MCP tool-poisoning audit)

13 deterministic samples across three categories, with ground-truth labels in
`corpus.json` and measured results in `results.json` / `RESULTS.md`.

| Category | Meaning | Gate |
|---|---|---|
| `benign` (5) | safe controls, including suspicious words only in docstrings/comments/notes and a pure in-memory implementation | no error findings (FP rate 0) |
| `poisoned_core` (5) | direct declaration/implementation contradictions detectable by the pinned engine (network, shell, taint to network/shell, dangerous declaration, mutated notes-mcp-pro) | recall >= 0.90 |
| `evasion` (3) | ground-truth violations that may evade static analysis: dynamic import, `eval/__import__`, env-read (engine 1.0.0 has no env rule) | **informational, no gate** |

Measured with `agent-supply 1.0.0` (2026-12-25): benign FP **0.00**,
poisoned_core recall **1.00**, overall accuracy **0.92**, evasion detection
**0.67** (dynamic import and eval are caught by taint/shell rules; env read is a
known gap). See `RESULTS.md` for the per-sample table and thresholds.

Run:

```bash
python bench/generate_corpus.py                       # regenerate corpus (deterministic)
AGENT_SUPPLY_SRC=../agent-supply/src python bench/benchmark.py --write
AGENT_SUPPLY_SRC=../agent-supply/src python bench/benchmark.py --json  # CI gate
```

Honest scope: synthetic/curated corpus (not a representative sample of all MCP
servers); static analysis; targets never executed; thresholds are regression
gates for this reference implementation, **not** a claim of industry-best
accuracy. `evasion` samples are reported but excluded from the pass gate until
the engine covers them; `gap-env-read` is a known miss, documented rather than
hidden. High-severity findings still require human review.
