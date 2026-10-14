# 🛡️ AI Model Supply Chain Security Tool

**Course**: Data Security and Privacy (`22AI73`) — VII Semester  
**Student**: **VISHUNU RAJAGOPAL AN**  
**USN**: `1DS23AI063`  
**Department**: Artificial Intelligence & Machine Learning (AIML)  
**Institution**: Dayananda Sagar College of Engineering (DSCE), Bengaluru  

---

## 📌 Executive Summary

With the rapid adoption of open foundational AI models and Large Language Models (LLMs) hosted on public hubs such as Hugging Face and PyPI, AI supply chain security has become a paramount cybersecurity concern. AI models combine framework software dependencies, unverified publisher metadata, and binary weight serialization formats (such as PyTorch `.bin` pickle files) which are vulnerable to arbitrary remote code execution (RCE), dependency confusion, typosquatting, and model poisoning.

This mini project delivers a complete, modular, end-to-end **AI Model Supply Chain Security Tool** engineered in Python with an interactive Web UI Application and REST API backend.

---

## 🏗️ Architecture & Module Breakdown

```
/Users/jayashreem/vishunu/dsu/s7/dsp/aat/
├── main.py                          # Main entry point (CLI, Server, Test runner)
├── requirements.txt                 # Project dependencies
├── README.md                        # Documentation & User Guide
├── core/                            # Core Analysis Engine Package
│   ├── __init__.py
│   ├── provenance.py                # Model metadata & HF Hub publisher verification
│   ├── pickle_scanner.py            # PyTorch Pickle opcode & SafeTensors auditor
│   ├── cve_auditor.py               # Dependency graph CVE & typosquatting detector
│   ├── sbom_generator.py            # SPDX 2.3 & CycloneDX 1.4 SBOM compiler
│   └── risk_engine.py               # Mathematical multi-attribute risk scoring engine
├── server/                          # Web Server & REST API Package
│   ├── __init__.py
│   └── api_server.py                # Python HTTP Server with REST endpoints (/api/scan)
├── static/                          # Web UI Application Frontend
│   ├── index.html                   # HTML Dashboard layout
│   ├── css/
│   │   └── style.css                # Glassmorphic CSS design system
│   └── js/
│       └── app.js                   # Frontend JS interacting with REST API
└── tests/                           # Automated Test Suite
    ├── test_pickle_scanner.py       # Pickle hazard unit tests
    ├── test_sbom.py                 # SBOM generator unit tests
    └── test_risk_engine.py          # Risk engine unit tests
```

---

## 🧮 Mathematical Model for Risk Evaluation

The system computes a composite supply-chain risk score ($S$) using a multi-attribute weighted linear combination:

$$S = w_1 \cdot R_{\text{provenance}} + w_2 \cdot R_{\text{format}} + w_3 \cdot R_{\text{vulnerability}} + w_4 \cdot R_{\text{license}}$$

### Weights & Parameters
* $w_1 = 0.25$ (Publisher Provenance Risk Weight)
* $w_2 = 0.35$ (Model Weight Serialization Format Risk Weight)
* $w_3 = 0.25$ (Dependency CVE & Typosquatting Risk Weight)
* $w_4 = 0.15$ (License Compliance Risk Weight)

---

## 🚀 How to Run the Project

### 1. Run Unit Test Suite
Verify that all core modules pass security assertions:
```bash
python3 main.py --test
```

### 2. Run CLI Model Provenance & SBOM Audit
Scan any open AI model from the terminal:
```bash
python3 main.py --scan "deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B"
```

### 3. Launch Web Application & REST API Server
Start the HTTP API server and launch the interactive Web Dashboard:
```bash
python3 main.py --serve --port 8080
```
Then access: **`http://localhost:8080/index.html`** in your browser.

The dashboard accepts any Hugging Face model ID in the `owner/model-name` form.
When the Hub is reachable it reads the repository's live sibling metadata,
including LFS SHA-256 object IDs and file sizes. If the Hub is unavailable, the
tool uses a deterministic heuristic profile and clearly labels the result as
`offline_heuristic`; do not treat that fallback as deployment approval.

The scan flow is:

`Hugging Face metadata → provenance/hash audit → SafeTensors/Pickle audit → dependency CVE/typosquat audit → risk score → SPDX/CycloneDX SBOM → report`

Use the **Full Risk Report** button to download the complete JSON result, or
download either SBOM from the SBOM Explorer tab. The same scan pipeline powers
the web API and CLI, so a teacher can demonstrate either interface.

---

## 📋 Features Overview

1. **Interactive Glassmorphic Dashboard**: Modern visual UI displaying live risk gauge meters, lineage graphs, and security findings.
2. **PyTorch Pickle Exploit Auditor**: Flags dangerous `.bin`/`.pkl` binary weights that allow arbitrary code execution during deserialization.
3. **SafeTensors Enforcement**: Recommends zero-copy safe weight storage.
4. **SPDX 2.3 & CycloneDX 1.4 Exporter**: One-click download for machine-readable JSON Software Bill of Materials (SBOM).

### Research-gap enhancement: static Pickle opcode evidence

The scanner now addresses a limitation of filename-only Pickle detection by
supporting non-executing opcode analysis through Python's `pickletools` module.
When raw Pickle bytes are supplied to `PickleSecurityScanner.analyze_pickle_opcodes`,
the report records opcode names, `GLOBAL`/`STACK_GLOBAL` references, suspicious
callables, severity, evidence, warnings, and `executed: false`. The policy is
centralized in `PickleSecurityScanner.CALLABLE_POLICY`; examples include
`posix.system`, `os.system`, and `subprocess.Popen`.

Model-repository scans currently receive metadata and file listings from the
Hugging Face API, not full model-weight downloads. Therefore repository Pickle
files are explicitly reported as `analysis_status: metadata_only` unless raw
bytes are provided, and metadata-only evidence is never presented as proof of
safety. The risk report includes `format_evidence` and a deployment
recommendation: `CONTINUE REVIEW`, `REMEDIATE OR ISOLATE`, or `BLOCK OR
ISOLATE`.

This enhancement improves static evidence quality for Pickle-style model
artifacts. It does not replace secure runtime loaders such as PickleBall.

### Demo inputs

- `mistralai/Mistral-7B-v0.1` — safe-format demonstration when live metadata is available.
- `deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B` — mixed-format demonstration.
- `unknown-publisher/unsafe-legacy-bert` — deterministic offline hazard demonstration.

The project is a static-analysis demonstrator: it never loads or executes model
weights. Dependency CVE data is intentionally a small teaching database rather
than a replacement for production scanners such as OSV, pip-audit, or Grype.
