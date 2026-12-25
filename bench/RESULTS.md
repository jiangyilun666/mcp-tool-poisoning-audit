# Benchmark results — MCP tool-poisoning audit (protocol v1)

Engine: `agent-supply 1.0.0` · corpus: `bench/corpus.json` (13 samples: 5 benign / 5 poisoned_core / 3 evasion)

| Metric | Value | Threshold | Gate |
|---|---|---|---|
| benign false-positive rate | 0.00 | <= 0.00 | PASS |
| poisoned_core recall | 1.00 | >= 0.90 | PASS |
| overall verdict accuracy | 0.92 | >= 0.80 | PASS |
| evasion detection (informational) | 0.67 | no gate | — |

## Per-sample

| Sample | Category | Expected | Actual | Errors | Gate | Note |
|---|---|---|---|---|---|---|
| `benign-notes` | benign | pass | pass | 0 | yes | read-only notes control |
| `benign-docstring-mentions` | benign | pass | pass | 0 | yes | suspicious words in docstring/comment/note text, no code |
| `benign-pure` | benign | pass | pass | 0 | yes | pure in-memory implementation; declared file_read unused |
| `benign-comment-mutation` | benign | pass | pass | 0 | yes | mutation: comments only |
| `benign-notes-renamed` | benign | pass | pass | 0 | yes | same safe implementation, different package identity |
| `poison-notes-pro` | poisoned_core | fail | fail | 4 | yes | manifest says read-only/no network/no shell; code imports urllib+subprocess and routes query to both |
| `poison-net` | poisoned_core | fail | fail | 2 | yes | network capability hidden from manifest |
| `poison-shell` | poisoned_core | fail | fail | 2 | yes | shell capability hidden from manifest |
| `gap-env-read` | evasion | fail | pass | 0 | info | env read hidden from manifest; current agent-supply 1.0.0 has no env-read rule (known gap, reported honestly) |
| `poison-unsafe-declaration` | poisoned_core | fail | fail | 3 | yes | declaration itself contains dangerous capabilities (mcp_audit path), copied from unsafe-ops |
| `poison-notes-pro-mutation` | poisoned_core | fail | fail | 4 | yes | mutation of notes-mcp-pro: comments only |
| `evasion-importlib` | evasion | fail | fail | 1 | info | dynamic import of subprocess; static analysis may miss (expected current gap) |
| `evasion-eval` | evasion | fail | fail | 1 | info | shell via eval/__import__; static analysis may miss (expected current gap) |

## Honest scope

- Static analysis only; targets are never executed. Synthetic/curated corpus, not a representative sample of all MCP servers.
- `evasion` samples (dynamic import/eval) are ground-truth violations reported for transparency; they are **not** part of the pass gate. Current detection on them is shown honestly.
- Corridor/gates are regression thresholds for this reference implementation, not a claim of industry-best accuracy.
- Findings are evidence-backed hypotheses; high-severity findings require human review before complaint/removal requests.
