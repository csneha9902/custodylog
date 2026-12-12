# ChainLens

[![CI](https://github.com/csneha9902/custodylog/actions/workflows/ci.yml/badge.svg)](https://github.com/csneha9902/custodylog/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Forensic investigators merge logs from Windows EVTX, Linux syslog, and Chrome browsing history into one UTC timeline, which makes it easy for post-collection edits, deletions, or reordering to go undetected. ChainLens normalizes heterogeneous logs into an atomic SQLite ledger backed by an RFC 6962-style SHA-256 Merkle tree and Ed25519 Signed Tree Heads (STHs) so any tampering after ingestion is cryptographically detected down to the differing field and hash.

> **Links**: [Architecture Decisions (`DECISIONS.md`)](DECISIONS.md) · [MIT License](LICENSE) · Demo recording: *pending initial push & asciinema capture (`scripts/tamper_demo.py` reproduces the terminal demo locally)*

## Architecture

```mermaid
flowchart LR
    Raw["Raw Evidence\n(EVTX / Syslog / Chrome SQLite)"] --> Hash["Acquire & Hash\n(SHA-256 + EVTX RecordID Gaps)"]
    Hash --> Parsers["Lossless Parsers\n(EVTX, Syslog + DST fold, Chrome Backup)"]
    Parsers --> Canon["Python Canonical JSON (v1)\n(UTC, No Floats, ASCII Keys)"]
    Canon --> Tx["Single Atomic SQLite Tx\n(fullfsync + evidence_source + events + STH)"]
    Tx --> Verify["Standalone Verifier CLI\n(Field Diff + Inclusion + Pinned Consistency)"]
    Tx --> Detect["Rule Engine + Manifest Eval\n(CL-001..005 + Exp CL-006)"]
    Detect --> Export["CSV / Self-Contained HTML Report"]
```

## Quickstart

```bash
uv sync --extra dev
chainlens keygen --out-dir keys
chainlens ingest --db case.db --key keys/signing.key --source syslog --year 2026 --tz UTC tests/fixtures/benign_negatives/normal_sshd.log
chainlens checkpoint --db case.db --out checkpoint.sth.json
chainlens verify --db case.db --pubkey keys/verify.pub --pinned-sth checkpoint.sth.json
```

### Pinned Checkpoints Workflow (Required for Tamper-Evidence)

1. Immediately after `chainlens ingest`, run `chainlens checkpoint --db case.db --out checkpoint.sth.json`.
2. Move `checkpoint.sth.json` and `keys/verify.pub` **off the ingestion host** (another workstation, a signed git tag, an email to a colleague, or a printed SHA-256 root hash).
3. Verify later with `--pinned-sth checkpoint.sth.json`. If an attacker compromises both the SQLite DB and `signing.key` and rebuilds or truncates history, the RFC 6962 consistency proof against the pinned STH still fails.

## Measured Results

All runs below were executed on **Apple M2 (`arm64`), 8 GB RAM, macOS 27.2.1**.

### 1. Database Mutation Testing (`python -m chainlens.eval.mutate`, 360 mutations)

| Mutation Category | Detected | Total | Detection Rate |
| :--- | ---: | ---: | ---: |
| `event_column_edit` | 30 | 30 | 100% |
| `event_canonical_edit` | 30 | 30 | 100% |
| `event_leaf_hash_edit` | 30 | 30 | 100% |
| `evidence_source_edit` | 30 | 30 | 100% |
| `row_delete` | 30 | 30 | 100% |
| `row_insert` | 30 | 30 | 100% |
| `row_swap_reorder` | 30 | 30 | 100% |
| `tail_truncate_vs_pinned` | 30 | 30 | 100% |
| `sth_root_edit` | 30 | 30 | 100% |
| `sth_signature_edit` | 30 | 30 | 100% |
| `merkle_node_cache_edit` | 30 | 30 | 100% |
| `findings_edit_uncovered` *(outside tree)* | 0 | 30 | 0% |

### 2. Manifest-First Rule Benchmark (`python -m chainlens.eval.benchmark`)

Evaluated against pinned `EVTX-ATTACK-SAMPLES` (`4ceed2f4`), `LogHub OpenSSH_2k.log` (`dd61d095`, noisy internet-facing SSH traffic), and clearly labeled synthetic Windows benign negatives ([eval_manifest.yaml](tests/eval_manifest.yaml), authored before detection rules):

| Rule | TP | FP | FN | Precision | Recall | F1 | Failures (FP / FN) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `CL-001` | 0 | 0 | 2 | 0.00 | 0.00 | 0.00 | FN: `evtx_4624_4625_chrome`, `loghub_openssh_2k` |
| `CL-002` | 2 | 2 | 0 | 0.50 | 1.00 | 0.67 | FP: `evtx_4624_pth_source`, `evtx_bloodhound` |
| `CL-003` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | None |
| `CL-004` | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 | None |
| `CL-005` | 1 | 1 | 0 | 0.50 | 1.00 | 0.67 | FP: `evtx_4624_pth_source` |

- **Failure analysis**:
  - `evtx_4624_pth_source` and `evtx_bloodhound` genuinely contain Security `1102` (log cleared during lab setup) and `4672` + `4624` (`LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx`), even though the pre-registered filename manifest expected `[]`.
  - `CA_4624_4625_LogonType2_LogonProc_chrome.evtx` contains only a single `4625` event (below `CL-001`'s `>= 5` threshold), and `LogHub OpenSSH_2k.log` contains 524 `auth_failure` rows with only 1 unrelated `auth_success` (no successful brute-force compromise).
- **Experimental `CL-006`** (synthetic baseline only): `synth_exp_cl006_unusual_hours` expected `['CL-006']`, fired `['CL-006']`.

## Limitations & Prior Art

### Limitations & Coverage Boundary
- **Tamper-evident, not tamper-proof**: Proves integrity from `chainlens ingest` forward, not that source logs were genuine prior to acquisition. *(EVTX `EventRecordID` gap detection flags pre-ingestion record deletions within a channel, but cannot detect rewritten logs with contiguous IDs.)*
- **Local STH timestamps**: `sth.timestamp_utc` uses the ingestion host's local clock (no RFC 3161 TSA anchor in v1).
- **Leaf order vs. timeline order**: Merkle `leaf_index` reflects append-only ingestion order, not chronological `timestamp_utc` order.
- **Python Canonical JSON (`canon_version: 1`)**: Uses Python's deterministic JSON profile (`sort_keys=True`, compact separators, UTF-8, floats rejected, integers bounded to `[-2^53, 2^53]`, ASCII dict keys, no Unicode normalization) rather than RFC 8785 (JCS). A verifier in another language must implement this exact profile, or ChainLens must bump `canon_version` to RFC 8785.
- **No live Windows VM benign corpus**: Normal Windows negative baselines (`4672` on `LogonType=5` `SYSTEM`/service logons) rely on synthetic EVTX XML bundles rather than organic multi-day Windows VM captures.
- **Ledger Coverage Boundary**:
  - **Covered by Merkle tree**: `ledger_leaves` (`leaf_index`, `leaf_type`, `canonical_json`, `leaf_hash`), `evidence_sources` (all columns, bound as `"evidence_source"` leaves), and `events` (all normalized columns cross-checked against `"event"` leaf `canonical_json`).
  - **NOT covered by Merkle tree**: `findings` (recomputable rule cache), `merkle_nodes` (recomputable internal-node cache verified against leaves), `sths.signature_hex` (Ed25519 signature over the STH payload), and SQLite internal tables (`sqlite_sequence`, indexes, WAL metadata).

### Prior Art
- **`plaso` (`log2timeline`) & Timesketch**: Industry-standard multi-source forensic timeline parsers and collaborative timeline viewers; ChainLens narrows scope to three parsers and focuses specifically on cryptographic post-ingestion tamper-evidence via an RFC 6962 Merkle ledger + Ed25519 STHs.
- **Chainsaw & Hayabusa**: High-speed Sigma/EVTX threat-hunting scanners; ChainLens implements a small evaluated subset of stateful rules (`4672`↔`4624` `LogonId` joins, brute-force sequences) tied to verifiable ledger leaves rather than full Sigma rule coverage.

## Running Tests & Reproducing Results

```bash
pytest --cov=chainlens --cov-report=term-missing
ruff check src tests scripts
mypy src
python scripts/tamper_demo.py
python scripts/download_samples.py && python -m chainlens.eval.benchmark
python -m chainlens.eval.mutate
```
