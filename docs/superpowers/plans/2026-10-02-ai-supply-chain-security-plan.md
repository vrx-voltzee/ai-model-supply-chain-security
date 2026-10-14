# AI Model Supply Chain Security MVP Implementation Plan

**Goal:** Finish the existing micro-project as a credible local dashboard that scans any Hugging Face model ID, analyzes provenance, serialization, dependency risk, and exports a supply-chain report.

**Architecture:** Keep the existing standard-library Python HTTP server and dashboard. Move scan orchestration into a testable server function used by both the HTTP endpoint and CLI, improve the provenance adapter to preserve live Hugging Face metadata and SHA-256/LFS hashes, and make fallback behavior explicit when the network or repository is unavailable. Retain the existing risk formula and SBOM generators, adding validation and report download affordances around them.

**Tech Stack:** Python 3.9+ standard library, `unittest`/`pytest`, Hugging Face Hub REST API, PyPI metadata REST API, HTML5, CSS3, vanilla JavaScript.

**Spec:** `1DS23AI063_VISHUNU_RAJAGOPAL_AN_AAT_Micro_Project_Report.docx` and `Micro Project _AAT_2026.pdf`.

## Global Constraints

- Risk equation: `S = w1*R_prov + w2*R_fmt + w3*R_vuln + w4*R_lic`.
- Weights: `w1=0.25`, `w2=0.35`, `w3=0.25`, `w4=0.15`; total must equal `1.0`.
- Risk bands: LOW `<25%`, MODERATE `25%–59.99%`, HIGH / CRITICAL `>=60%`.
- Required output formats: SPDX 2.3 and CycloneDX 1.4 JSON.
- Do not deserialize model pickle files; inspect metadata/opcodes only.
- Preserve an offline heuristic fallback so the classroom demo works without network access, and label it honestly.

## Review Focus

- Invalid or unsafe model identifiers return a clear client error rather than scanning an unintended path.
- A real Hugging Face repository with LFS metadata retains file hashes and sizes.
- A missing/network-unavailable repository is visibly marked heuristic instead of being presented as live evidence.
- A safe model produces no fabricated pickle finding, while a legacy model still demonstrates the hazard path.
- The complete report and each SBOM can be downloaded from the UI without requiring a database or extra service.

### Task 1: Harden the provenance adapter and scan boundary

**Files:**
- Modify: `core/provenance.py`
- Modify: `server/api_server.py`
- Test: `tests/test_scan_pipeline.py`

**Interfaces:**
- Produces `validate_model_id(model_id) -> str`, `scan_model(model_id) -> dict`, and provenance file records containing `sha256`, `size_bytes`, and `source` when available.

- [ ] Add tests for validation, live sibling metadata mapping, and explicit fallback status.
- [ ] Implement the minimal validation and metadata mapping.
- [ ] Centralize API orchestration in `scan_model` and make the HTTP handler delegate to it.
- [ ] Run the focused tests and the full test suite.

### Task 2: Make CLI and report output use the same pipeline

**Files:**
- Modify: `main.py`
- Modify: `server/api_server.py`
- Test: `tests/test_scan_pipeline.py`

**Interfaces:**
- CLI consumes `scan_model` and writes the same report shape returned by `/api/scan`.

- [ ] Test that a scan result includes provenance, weight audits, CVE audit, risk assessment, findings, and both SBOMs.
- [ ] Replace duplicate CLI heuristics with the shared scan pipeline and add report metadata.
- [ ] Run CLI smoke verification with a deterministic offline model name.

### Task 3: Finish the dashboard workflow and documentation

**Files:**
- Modify: `static/index.html`
- Modify: `static/js/app.js`
- Modify: `static/css/style.css`
- Modify: `README.md`

**Interfaces:**
- Frontend consumes the stable scan payload and provides scan, history, SBOM download, and full-report download actions.

- [ ] Test the static page for duplicate/malformed markup and required controls with lightweight source assertions.
- [ ] Fix dashboard markup defects, add full report download, surface evidence source and file hash metadata, and improve responsive behavior.
- [ ] Document run commands, live/offline behavior, demo models, and limitations.

### Task 4: Verification and handoff

- [ ] Run `python3 -m pytest -q`.
- [ ] Run `python3 main.py --scan unknown-publisher/unsafe-legacy-bert` and inspect JSON/report output.
- [ ] Start the server and exercise `/api/status` and `/api/scan` with a local HTTP smoke test.
- [ ] Verify no generated artifacts or secrets were introduced.
