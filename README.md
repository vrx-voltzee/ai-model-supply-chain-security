# AI Model Supply Chain Security

A Python CLI and local web dashboard that audits Hugging Face model repository metadata for provenance, weight-format, dependency, and license risks, then produces SBOM reports. It helps reviewers spot supply-chain concerns before choosing whether to use an open model; it is a static-analysis aid, not a deployment approval or a replacement for production security scanners.

## Features

- Reads model metadata and file listings from the Hugging Face Hub API; clearly labels deterministic heuristic results when live metadata is unavailable.
- Reviews publisher metadata, license and custom-code indicators, and model weight formats.
- Flags Pickle-style weight files. Opcode analysis is non-executing and runs only when raw bytes are supplied; repository scans use metadata and do not download model weights.
- Audits an inferred, teaching-oriented dependency set for modeled CVE and typosquatting risks. This is not a full dependency scanner.
- Calculates a weighted risk assessment and deployment recommendation.
- Generates SPDX 2.3 and CycloneDX 1.4 SBOM JSON.
- Provides a local HTTP API and browser dashboard, with scan history.

## Requirements and setup

Use Python 3 and install the dependencies listed in `requirements.txt`:

```bash
git clone https://github.com/vrx-voltzee/ai-model-supply-chain-security.git
cd ai-model-supply-chain-security
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Usage

Run the unit tests:

```bash
python3 main.py --test
```

Scan a Hugging Face model ID (the command writes `supply_chain_risk_report.json`):

```bash
python3 main.py --scan "deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B"
```

Start the dashboard and API:

```bash
python3 main.py --serve --port 8080
```

Open [http://localhost:8080/index.html](http://localhost:8080/index.html). The API accepts scans at `POST /api/scan`; `GET /api/history` and `GET /api/status` expose scan history and server status.

## Project structure

```text
main.py                       CLI, test runner, and server entry point
model_supply_chain_security.py Compatibility entry point
core/
  provenance.py               Hugging Face metadata and provenance checks
  pickle_scanner.py           Static weight-format and Pickle opcode checks
  cve_auditor.py               Dependency risk checks
  risk_engine.py               Risk scoring and recommendations
  sbom_generator.py            SPDX and CycloneDX output
server/api_server.py           HTTP API and static-file server
static/                        Dashboard HTML, CSS, and JavaScript
tests/                         Unit and scan-pipeline tests
requirements.txt               Python dependencies
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
