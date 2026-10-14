# AI Model Supply Chain Security — Demo Explanation Doc

**Student**: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)  
**Course**: Data Security and Privacy (22AI73), VII Sem AIML, DSCE  
**Guide**: Dr. Aruna M G

---

## What This Project Does

This tool scans any Hugging Face AI model and produces a full security audit report covering:

1. **Provenance** — Who published the model, is the publisher verified, what license
2. **Weight Format Safety** — Are weights in SafeTensors (safe) or PyTorch pickle .bin (dangerous RCE hazard)
3. **Dependency CVE Audit** — Known vulnerabilities in packages the model depends on
4. **Typosquatting Detection** — Flags unverified/suspicious package sources
5. **Composite Risk Score** — Mathematical weighted score (0–100%)
6. **SBOM Generation** — SPDX 2.3 and CycloneDX 1.4 JSON output
7. **Static Pickle Opcode Evidence** — Uses `pickletools` without loading or executing weights

---

## How to Run

```bash
cd /Users/jayashreem/Vishunu/dsu/s7/dsp/aat

# Run tests (all 19 should pass)
python3 main.py --test

# Launch web dashboard
python3 main.py --serve --port 8080
# Then open http://localhost:8080/index.html

# Or CLI scan
python3 main.py --scan "mistralai/Mistral-7B-v0.1"
```

When the dashboard opens, the model field is intentionally blank and no scan
starts automatically. Select a Quick Load chip or enter a Hugging Face model ID,
then click **Scan Model**. The six demo chips are arranged as two green models,
two amber models, and two red models:

- 🟢 `deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B`
- 🟢 `google/gemma-2-2b-it`
- 🟡 `mistralai/Mistral-7B-v0.1`
- 🟡 `tiiuae/falcon-7b-instruct`
- 🔴 `untrusted-user/malicious-pickle-model`
- 🔴 `unknown-publisher/unsafe-legacy-bert`

The REST route `/api/scan` is an internal backend endpoint used by the
dashboard with `POST` JSON requests. It is not a second page to open during the
demo. Use `/index.html` as the presentation URL.

Example API request (for technical validation, not the presentation flow):

```bash
curl -X POST http://localhost:8080/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"model_id":"unknown-publisher/unsafe-legacy-bert"}'
```

The response is JSON containing the same risk result used by the dashboard,
including `provenance`, `weight_audits`, `cve_audit`, `risk_assessment`,
`findings`, and both SBOM documents. A direct browser `GET /api/scan` is only a
convenience redirect to the dashboard; scanning happens on `POST`.

---

## Demo Flow for Teacher

### Step 1: Show the Dashboard
- Open `http://localhost:8080/index.html`
- Point out the glassmorphic UI with risk gauge, model input, and results panels

### Step 2: Scan a SAFE model (LOW RISK)
- Input: `meta-llama/Llama-3.1-8B-Instruct`
- Expected: **2.25% LOW RISK** (green)
- Talking point: "100% SafeTensors, verified publisher, clean dependencies"

### Step 3: Scan another SAFE model (for comparison)
- Input: `Qwen/Qwen2.5-7B-Instruct` or `microsoft/phi-2`
- Expected: **0.0% LOW RISK** (green)
- Talking point: "100% SafeTensors, verified publisher, no CVEs"

### Step 4: Scan a MODERATE model
- Input: `deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B`
- Expected with current live HF metadata: **0.0% LOW RISK** (green)
- Then try `mistralai/Mistral-7B-v0.1` or `tiiuae/falcon-7b-instruct` → approximately **49.75% / 58.75% MODERATE RISK** (amber)
- Talking point: "Mixed format OR has CVEs/typosquatting risks"

### Step 5: Scan a HIGH RISK model
- Input: `unknown-publisher/unsafe-legacy-bert`
- Expected: **86.5% HIGH/CRITICAL RISK** (red)
- Talking point: "Unverified publisher, unsigned pickle weights, CVE-2021-33026, typosquatting — multiple red flags"

### Step 6: Try a RANDOM model (teacher's choice)
- Any model ID the teacher picks will work
- If it's a real HF model → live API data is fetched with actual file hashes
- If it's fake/unknown → offline heuristic kicks in and clearly labels it as `offline_heuristic`
- Invalid input → validation error message

### Step 7: Show the SBOM
- Click "SPDX SBOM" or "CycloneDX SBOM" tab
- Download the JSON — show it's standards-compliant machine-readable format

---

## Key Points to Explain

| Topic | What to Say |
|---|---|
| **Why pickle is dangerous** | Python pickle deserialization runs arbitrary code via `__reduce__`. A malicious .bin file can execute `os.system("rm -rf /")` just by loading it. |
| **Opcode evidence** | `pickletools` disassembles supplied bytes statically. It records suspicious `GLOBAL`/`STACK_GLOBAL` references and always reports `executed: false`; repository scans are `metadata_only` when weights are not downloaded. |
| **Why SafeTensors is safe** | Zero-copy memory-mapped format. No code execution path — it's pure tensor data. |
| **Risk formula** | S = 0.25*R_prov + 0.35*R_fmt + 0.25*R_vuln + 0.15*R_lic. Format gets highest weight (0.35) because RCE is the most severe threat. |
| **Live vs Offline** | Tool tries Hugging Face API first. If network fails or model doesn't exist, it uses deterministic heuristics and clearly labels result as `offline_heuristic`. |
| **SBOM** | Software Bill of Materials — like an ingredient list for software. SPDX 2.3 is the Linux Foundation standard. |

---

## What Each Module Does

| Module | File | Purpose |
|---|---|---|
| Provenance Auditor | `core/provenance.py` | Fetches HF API, verifies publisher, extracts files/license |
| Pickle Scanner | `core/pickle_scanner.py` | Static opcode evidence for raw Pickle bytes; flags .bin/.pkl metadata as hazardous and certifies .safetensors as safe |
| CVE Auditor | `core/cve_auditor.py` | Checks deps against CVE database, detects typosquatting |
| SBOM Generator | `core/sbom_generator.py` | Outputs SPDX 2.3 + CycloneDX 1.4 JSON |
| Risk Engine | `core/risk_engine.py` | Computes weighted composite risk score |
| Web Server | `server/api_server.py` | REST API + serves dashboard |

---

## Test Results (All Passing)

```
tests/test_pickle_scanner.py  — 7 tests PASS
tests/test_risk_engine.py     — 4 tests PASS
tests/test_sbom.py            — 2 tests PASS
tests/test_scan_pipeline.py   — 6 tests PASS
Total: 19/19 PASS
```

---

## Reference Model Results

| Model | Risk Score | Category | Notes |
|---|---|---|---|
| meta-llama/Llama-3.1-8B-Instruct | 2.25% | LOW | 100% safetensors, Llama license |
| Qwen/Qwen2.5-7B-Instruct | 0.0% | LOW | 100% safetensors, no CVEs |
| mistralai/Mistral-7B-v0.1 | 49.75% | MODERATE | Mixed safetensors + pickle bin |
| microsoft/Phi-3-mini-4k-instruct | 35.0% | MODERATE | All safetensors but risk calculation shows format risk |
| deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B | 0.0% | LOW | All safetensors in current HF metadata |
| tiiuae/falcon-7b-instruct | 58.75% | MODERATE | Mixed formats + CVEs + typosquatting |
| BAAI/bge-m3 | 49.75% | MODERATE | Mixed pickle + safetensors + CVEs |
| unknown-publisher/unsafe-legacy-bert | 86.5% | HIGH/CRITICAL | Unverified, pickle files, CVEs, typosquat |

*Note: These are reference results when live Hugging Face metadata is available.
Repository contents and dependency assumptions can change. If the Hugging Face
API is unavailable, the app clearly labels the result `offline_heuristic`; in
that mode, verified publishers may receive lower fallback scores than the
reference moderate scores. For the strongest demo, run with network access and
show the Data Source card as Live HF API.*

---

## If Teacher Asks "What About [Random Model]?"

**Just type it in.** The tool handles:
- ✅ **Real models** → live HF API data with actual file hashes & sizes
- ✅ **Fake/unknown models** → offline heuristic with clear `offline_heuristic` label  
- ✅ **Invalid input** → validation error message (proper owner/name format required)

**No model is "pre-trained"** into the tool — everything is computed dynamically from live data or deterministic heuristics.

The dependency CVE list is a small teaching database for this micro-project,
not a replacement for production tools such as OSV-Scanner, pip-audit, or
Grype. The generated report includes provenance, weight audits, dependency
findings, risk mathematics, SPDX 2.3, and CycloneDX 1.4 JSON.
