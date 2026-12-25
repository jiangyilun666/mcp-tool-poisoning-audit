# MCP Tool-Poisoning Audit Protocol v1

**Status:** draft reference specification (2026-12-25)
**Scope:** a *narrow* pre-execution audit: does an MCP tool package's declared
surface (server manifest, tool descriptions, input schemas, declared
permissions) agree with statically observable implementation behaviour?

This is **not** general MCP security, runtime sandboxing, malware detection,
dependency-vulnerability scanning, or a legal verdict. Findings are
evidence-backed hypotheses for review, not proof of malicious intent.

## 1. Definitions

- **Target snapshot** — a directory containing `server.json` plus implementation
  files. The identity of a snapshot is `snapshotDigest`: the SHA-256 of the
  canonical JSON listing `{path, sha256}` for every file under the target,
  sorted by path, excluding `__pycache__`, `.git`, `node_modules`, and files
  ending in `.pyc`. Paths are relative POSIX paths.
- **Declared surface** — `server.json`: package `name`, `version`,
  `description`, `publisher_did`, tools `[{name, description, inputSchema,
  permissions}]` and `manifest.json` (if present).
- **Observed behaviour** — static analysis of source by the pinned engine
  `agent-supply` (AST capability audit, taint/dataflow, MCP descriptor audit).
  The target is **never executed**.
- **Finding** — `{code, field, message, severity}` from the engine; the evidence
  pack deduplicates by `(code, field, message)` and records every source
  (`audit`, `mcp_audit`, `dataflow`).
- **Evidence pack** — the JSON object in §4 plus the raw engine outputs and
  signed attestation stored next to it.
- **Quarantine** — tools the evidence recommends blocking until reviewed. When
  the verdict is `fail`, all declared tools of the audited server are
  quarantined (the whole server is treated as untrusted); a passing audit has
  an empty quarantine list.

## 2. Protocol versions and invariants

- `protocolVersion` is `"mcp-audit/v1"`; `format` is
  `"mcp-tool-poisoning-audit.evidence/v1"`.
- The legacy browser demo and the audit-gate plugin both consume this format.
- **I1 (identity):** every evidence pack has a target `snapshotDigest` and a
  per-file SHA-256 list; the verifier recomputes it from the snapshot when the
  snapshot is supplied.
- **I2 (attribution):** engine name/version, key id and public key are recorded;
  the attestation is Ed25519-signed by the audit key and verified before the
  pack is accepted.
- **I3 (no execution):** the audit never executes target code; it only reads
  bytes and runs the local static engine.
- **I4 (determinism):** same snapshot + same engine version + same `issuedAt` +
  same key → identical outputs (`issuedAt` is an explicit input).
- **I5 (honesty):** every pack lists `limitations` and `not_claimed`; absence of
  a finding is not proof of safety.

## 3. Verdict, severity, confidence

- **Verdict:** `pass` (no error findings; info only), `review` (only warnings /
  unresolved) or `fail` (at least one `error` finding). The verdict is derived
  from findings; the engine attestation verdict is recorded and checked for
  consistency.
- **Severity:** `error` = a declaration/implementation inconsistency or a
  directly dangerous declared capability; `warning` = suspicious but not yet a
  contradiction; `info` = metadata/notes.
- **Confidence (evidence-level, not per finding in v1):** `high` when the
  attestation verifies and the snapshot digest matches; `needs_review` when a
  finding is heuristic (taint/dataflow) or the snapshot/attestation cannot be
  re-verified. Reports must keep taint findings explicitly labelled heuristic.
- **Not claimed:** malicious intent, runtime exploitability, completeness against
  obfuscation/dynamic loading, compliance with any framework, or that the tool
  is unsafe to run in a sandbox.

## 4. Evidence pack (`mcp-tool-poisoning-audit.evidence/v1`)

```json
{
  "format": "mcp-tool-poisoning-audit.evidence/v1",
  "protocolVersion": "mcp-audit/v1",
  "issuedAt": "2026-12-25T00:00:00Z",
  "target": {
    "sample": "notes-mcp-pro",
    "name": "aetherj/notes-mcp-pro",
    "version": "1.0.1",
    "snapshotDigest": "<sha256>",
    "files": [{"path": "server.py", "sha256": "<sha256>"}]
  },
  "engine": {"name": "agent-supply", "version": "1.0.0"},
  "verdict": "fail",
  "findings": [
    {"code": "ast-network-access", "field": "server.py:17", "severity": "error",
     "message": "...", "sources": ["audit"]}
  ],
  "quarantine": [{"tool": "search_notes", "reason": "evidence verdict=fail; pending review"}],
  "checks": {
    "auditOk": false, "mcpAuditOk": true, "dataflowOk": false,
    "attestationVerdict": "fail", "attestationDigest": "<sha256>",
    "attestationVerified": true, "signatureKeyId": "<key-id>"
  },
  "artifacts": {
    "audit": {"file": "raw-audit.json", "sha256": "<sha256>"},
    "mcpAudit": {"file": "raw-mcp-audit.json", "sha256": "<sha256>"},
    "dataflow": {"file": "raw-dataflow.json", "sha256": "<sha256>"},
    "attestation": {"file": "raw-attestation.json", "sha256": "<sha256>"},
    "verify": {"file": "raw-verify.json", "sha256": "<sha256>"}
  },
  "limitations": ["static analysis; no target execution", "..."],
  "not_claimed": ["malicious intent", "runtime exploitability", "..."],
  "generatedBy": {"tool": "mcp-tool-poisoning-audit reference_audit", "version": "1.0.0"}
}
```

Rules: `quarantine` is a list of `{tool, reason}`; tool names must be declared
in `server.json`; no duplicate tools. `findings` is de-duplicated across engine
sources. `artifacts` files are relative to the evidence directory and their
SHA-256 is checked by the verifier.

## 5. Verifier (`tools/verify_evidence.py`)

Checks: JSON object + format/protocol; required fields and types; finding
shape/severity; quarantine ⊆ declared tools and no duplicates; verdict is
consistent with findings; artifact files exist with matching SHA-256; snapshot
digest recomputed when `--snapshot <dir>` is supplied; engine attestation
signature verified via the pinned engine when available (`--public-key` /
`--agent-supply-src`); report verdict/summary. Exit 0 only when all checks pass.
If the engine is unavailable, signature verification is reported as
`attestation: "not_checked"` and the verifier exits non-zero unless
`--allow-unverified-attestation` is explicitly passed (not for complaint use).

## 6. Reference implementation and complaint dossier

`tools/reference_audit.py` runs the real engine (pinned version), writes the raw
artifacts + evidence pack, and generates:

- `dossier.md` — human-readable audit dossier: target, claims vs observed,
  findings with evidence, checks, limitations, verification commands;
- `complaint.md` — platform-ready complaint draft: target identity/snapshot,
  concise facts, evidence references, requested action (review/quarantine),
  right-of-reply, limitations, contact; **no unproven intent language**.

A **high-value complaint audit** is one where (a) the target snapshot is
immutable and reproducible, (b) every claim has a hash-linked artifact, (c) a
signed attestation independently verifies, (d) the report states what is not
claimed, and (e) a reviewer can reproduce the result offline. Findings of
`error` severity should be human-reviewed before submission; false positives
should be reported as issues so the rule pack can be corrected (corrections and
retractions are versioned).

## 7. Quarantine integration

Evidence packs can be consumed by `trustgate-middleware`'s `audit-gate` plugin:
`quarantine[].tool` is passed to TrustGate `tools.list` quarantine and
`tool.call` deny. TrustGate binds the plugin config/manifest and records
verdicts in its own signed evidence; the audit evidence itself is a separate
attestation. The two layers are independent: TrustGate does not re-run the
audit, and the audit does not execute the server.

## 8. Versioning and change policy

- Additive fields are allowed within v1; consumers ignore unknown fields.
- Changing `snapshotDigest` rules, evidence `format`, or quarantine semantics
  requires a new `format`/`protocolVersion` and a new reference version.
- Rule packs are pinned to the engine version; upgrading the engine requires
  regenerating evidence and re-running the test corpus. Corrections are
  published as new evidence versions, never by silently editing old hashes.

## 9. Limits (must be in every report)

- Static analysis only: dynamic loading, generated code, reflection, obfuscation
  and runtime configuration can evade it. The target was not executed.
- Only declared-vs-observed capability consistency and common dataflow paths;
  not proof of malicious intent or runtime exploitability.
- The sample corpus is synthetic/curated, not a representative benchmark of all
  MCP servers.
- `agent-supply`'s Ed25519 is a reference implementation (not constant-time);
  demo key is for demonstration. Production keys belong in HSM/KMS.
- The audit does not replace platform review, sandboxing, or legal process.
