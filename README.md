# evproof

**Evidence IR + Deterministic Proof Verifier** for AI security investigations — built in 100% pure Go standard library (zero third-party dependencies).

`evproof` physically separates **probabilistic AI exploration** from **deterministic evidence production & verdict verification**. An AI agent can propose hypotheses and submit structured `ClaimBundle`s, while a zero-LLM Proof Verifier enforces cryptographic anchor integrity, orthogonal plane admission, 4-valued epistemic logic (`TRUE` / `FALSE` / `UNKNOWN` / `CONFLICT`), witness-aware closed-world guards, and mandatory coverage-gap disclosure.

## Architecture

- **`pkg/ir`**: Canonical `EvidenceAtom`, dotted sub-plane validation & prefix matching (`control_plane.gateway`, `host_runtime.proc`), deterministic SHA-256 content addressing, and optional session HMAC-SHA256.
- **`pkg/ledger`**: Thread-safe, append-only ledger with strict `Reader` / `Writer` trust separation, deep-copy isolation, and bounded integrity-checked JSONL persistence.
- **`pkg/logic`**: 4-valued epistemic algebra (`Not`, `And`, `Or`, `Join`, `Lift`, `IsFactRefClosed`) preserving De Morgan's Laws and global `CONFLICT` dominance.
- **`pkg/verifier`**: 6 deterministic gates (`G1`–`G6`) backed by an extensible `PolicyRegistry` (Policy-as-Code JSON packs + declarative `RequiredFactPredicates`).
- **`pkg/adapter/nginxdiscovery`**: Fail-closed producer adapter ingesting `readonly-nginx-discovery` `findings.json` into canonical `EvidenceAtom`s with scoped `SymbolicUnknown`s and `CoverageGap`s.
- **`pkg/mcp` & `cmd/evproof-mcp`**: Minimal stdio MCP (JSON-RPC 2.0) server exposing read-only `list_evidence`, `get_evidence`, `list_policies`, and `submit_claim`.
- **`policies/`**: Embedded `core.json` universal archetypes and `domain-cloudsec.json` (Nginx route exposure, Redis RCE, K8s CIS offline pass, live-validated secrets).

## Quickstart

```bash
# Run full TDD test suite with race detector
go test -race -v ./...

# Run end-to-end reject -> remediate -> accept demo
go run ./cmd/evproof-demo

# Start minimal stdio MCP server with readonly-nginx-discovery findings
go run ./cmd/evproof-mcp --nginx-findings /path/to/findings.json
```

## Extending with New Detection Types

Add a JSON policy pack and pass `--policy my-pack.json` to `evproof-mcp` (or call `registry.LoadPackFile`) — no verifier kernel code changes required.
