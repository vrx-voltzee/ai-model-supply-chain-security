# Contributing

Thank you for considering a contribution. This project is a Python CLI and local dashboard for static review of Hugging Face model metadata, weight formats, modeled dependency risks, and SBOM output.

## Getting started

Follow the setup instructions in [README.md](README.md). In short:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Tests

Run the existing test suite before submitting a change:

```bash
python3 main.py --test
```

Add or update focused tests in `tests/` when changing scanner, provenance, risk scoring, SBOM, or scan-pipeline behavior.

## Project-specific guidance

- Keep Pickle inspection static and non-executing. Do not deserialize or execute model data as part of analysis.
- Keep metadata-only results distinct from raw-byte opcode analysis. Repository scans inspect metadata and do not download full model weights.
- Label offline heuristic results clearly; do not present them as live Hugging Face evidence.
- The dependency audit uses a small teaching-oriented model and is not a replacement for a production vulnerability scanner.
- Do not commit credentials, local environment files, or unrelated files.

## Proposing a change

For substantial changes, open an issue first to discuss the intended behavior. For a pull request, describe the change and its impact, link any related issue, and include the test command and outcome. Keep changes focused and update the README when user-facing behavior or commands change.
