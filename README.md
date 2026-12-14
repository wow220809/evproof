# evproof

English | [简体中文](./README.zh-CN.md)

**Evidence IR + Deterministic Proof Verifier** for AI security investigations — built in 100% pure Go standard library (zero third-party dependencies).

`evproof` physically separates **probabilistic AI exploration** from **deterministic evidence production & verdict verification**. An AI agent can propose hypotheses and submit structured `ClaimBundle`s, while a zero-LLM Proof Verifier enforces cryptographic anchor integrity, orthogonal plane admission, 4-valued epistemic logic (`TRUE` / `FALSE` / `UNKNOWN` / `CONFLICT`), witness-aware closed-world guards, and mandatory coverage-gap disclosure.

## Architecture

- **`pkg/ir`**: Canonical `EvidenceAtom`, dotted sub-plane validation & prefix matching (`control_plane.gateway`, `host_runtime.proc`), two-tier strength (`proven_present` / `configured_intent_only` vs `observed_raw_excerpt`), deterministic SHA-256 content addressing, and optional session HMAC-SHA256.
- **`pkg/ledger`**: Thread-safe, append-only ledger with strict `Reader` / `Writer` trust separation, deep-copy isolation, and bounded integrity-checked JSONL persistence.
- **`pkg/logic`**: 4-valued epistemic algebra (`Not`, `And`, `Or`, `Join`, `Lift`, `IsFactRefClosed`) preserving De Morgan's Laws and global `CONFLICT` dominance.
- **`pkg/verifier`**: 6 deterministic gates (`G1`–`G6`) backed by an extensible `PolicyRegistry` (Policy-as-Code JSON packs + declarative `RequiredFactPredicates`) and `CapabilityCatalog` (cost-ordered gap-to-producer routing with airgap downgrade).
- **`pkg/snapshotfs`**: Unified read-only, root-confined, symlink-refusing virtual filesystem (`SnapshotFS` / `DirFS`) with read quotas, `ObserveDirListing`, `ObserveGlob`, and `ObserveRawExcerpt` for open-ended AI exploration without breaking proof boundaries.
- **`pkg/evaluator/` & `corpus/`**: Built-in deterministic semantic evaluators operating purely on `SnapshotFS` (`nginx` AST with `add_header` block reset & HTTP/2 override; `sshd` First-Match-Wins & `Match` symbolic unknowns; `redis` LWW `bind`/`protected-mode`, `aclfile`/`user default` auth state machine, and RCE command triage; `k8snode` systemd unit/drop-in resolver, Kubelet 4-layer precedence with KEP-3983 `--config-dir` leaf-merge, and dynamic `kube-apiserver` Static Pod discovery) backed by a directory-driven Golden Forensic Corpus.
- **`scripts/check_hygiene.sh`**: Fail-closed hygiene check ensuring synthetic Golden Corpus fixtures contain zero internal markers, RFC1918 IPs, or live secret prefixes.
- **`pkg/mcp` & `cmd/evproof-mcp`**: Minimal stdio MCP (JSON-RPC 2.0) server exposing read-only `list_evidence`, `get_evidence`, `list_policies`, `list_capabilities`, and catalog-enriched `submit_claim`. When launched with `--snapshot-root`, it additionally exposes the 7 deterministic read-only snapshot tools (`nginx_eval_config`, `sshd_eval_config`, `redis_eval_config`, `k8snode_eval_config`, `disk_list_dir`, `disk_glob`, `disk_read_range`) that append verified atoms to the in-memory session ledger (without modifying `--ledger` on disk).
- **`policies/`**: Embedded `core.json` (including `core.ai_assisted_finding`), `domain-cloudsec.json`, and `catalog-default.json` (capability catalog mapping cross-plane runtime/control-plane datasources such as HIDS, CSPM, and KSPM alongside read-only disk evaluators).

## Quickstart

```bash
# Run full TDD test suite with race detector
go test -race -v ./...

# Run end-to-end reject -> remediate -> accept demo
go run ./cmd/evproof-demo

# Start minimal stdio MCP server with a read-only mounted snapshot root (enabling all 4 evaluators + disk_list_dir/disk_glob/disk_read_range)
go run ./cmd/evproof-mcp \
  --snapshot-root ./corpus/k8snode/case-001-systemd-dropin-cli-overrides-yaml/fs \
  --snapshot-plane host_persisted \
  --snapshot-id demo-node-01
```

## Extending with New Detection Types

Add a JSON policy pack and pass `--policy my-pack.json` to `evproof-mcp` (or call `registry.LoadPackFile`) — no verifier kernel code changes required.
