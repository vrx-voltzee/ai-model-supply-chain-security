# 🛡️ AI Model Supply Chain Security — Teacher Live Demo & Test Guide

**Student Name**: VISHUNU RAJAGOPAL AN  
**USN**: `1DS23AI063`  
**Course**: Data Security and Privacy (`22AI73`) — VII Sem AIML, DSCE  

---

## 📌 1. Scientific Explanation of Risk Scoring

### Why do some secure models score 0% – 6% while others score 30% – 87%?
The composite risk score ($S$) is calculated using the weighted multi-attribute model:

$$S = 0.25 \cdot R_{\text{provenance}} + 0.35 \cdot R_{\text{format}} + 0.25 \cdot R_{\text{vulnerability}} + 0.15 \cdot R_{\text{license}}$$

1. **0.00% – 6.75% (LOW RISK - GREEN)**:
   * **Why**: Modern models like `mistralai/Mistral-7B-v0.1`, `Qwen/Qwen2.5-7B`, and `meta-llama/Llama-3.1-8B` store weights in **100% `.safetensors` format** ($R_{\text{format}} = 0.00$). `.safetensors` is a zero-copy memory-mapped format designed specifically by Hugging Face to be **physically incapable of executing code**. Combined with verified publishers and clean dependencies, their risk is authentically low.
2. **29.75% – 37.88% (MODERATE RISK - AMBER)**:
   * **Why**: Models like `deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B` include legacy PyTorch `.bin` pickle files alongside `.safetensors`. PyTorch `.bin` files use Python pickle deserialization which carries arbitrary code execution hazards ($R_{\text{format}} = 0.85$), driving the overall score up to ~32%.
3. **64.75% – 87.50% (HIGH / CRITICAL RISK - RED)**:
   * **Why**: Models from unverified publishers containing unsigned PyTorch `.bin`/`.pkl` pickle binaries with detected `GLOBAL os.system` RCE opcodes or `trust_remote_code=True` flags score critical risk ($R_{\text{format}} = 1.00$, $R_{\text{provenance}} = 0.60$), triggering immediate security alerts.

---

## 🎯 2. Preset Preset Models (On Dashboard Buttons)

| Model ID | Verified Publisher | Weight Format | CVE Status | Risk Score % | Category |
|---|---|---|---|---|---|
| `mistralai/Mistral-7B-v0.1` | ✅ mistralai | 100% SafeTensors | Clean (0 CVEs) | **0.00%** | 🟢 **LOW RISK** |
| `Qwen/Qwen2.5-7B-Instruct` | ✅ Qwen | 100% SafeTensors | Clean (0 CVEs) | **0.00%** | 🟢 **LOW RISK** |
| `meta-llama/Llama-3.1-8B-Instruct` | ✅ meta-llama | 100% SafeTensors | Clean (0 CVEs) | **2.25%** | 🟢 **LOW RISK** |
| `google/gemma-2-9b-it` | ✅ google | 100% SafeTensors | Clean (0 CVEs) | **2.25%** | 🟢 **LOW RISK** |
| `deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B` | ✅ deepseek-ai | Mixed (.safetensors + .bin) | CVE-2023-7018 | **29.75%** | 🟡 **MODERATE RISK** |
| `untrusted-user/malicious-pickle-model` | ❌ Unverified | Unsigned PyTorch Pickle | CVE-2021-33026 (RCE) | **86.50%** | 🔴 **CRITICAL RISK** |

---

## 🔬 3. ADDITIONAL Real Models for Teacher Testing (Copy-Paste Live into Search Bar)

Copy and paste any of these **10 additional REAL Hugging Face model IDs** into the search bar during your professor demonstration to show live API parsing and dynamic security scoring:

| # | Model ID (Copy & Paste into Search Bar) | Model Family | Key Security Profile | Expected Score & Status |
|---|---|---|---|---|
| **1** | `microsoft/Phi-3-mini-4k-instruct` | Microsoft Phi-3 | 100% SafeTensors, Verified Microsoft Org, MIT License | 🟢 **0.00% (LOW RISK)** |
| **2** | `tiiuae/falcon-7b-instruct` | Falcon 7B | TII UAE Verified, SafeTensors + Bin fallback | 🟡 **29.75% (MODERATE RISK)** |
| **3** | `THUDM/glm-4-9b-chat` | GLM-4 | THUDM, Custom Code execution flag (`trust_remote_code`) | 🔴 **64.75% (HIGH RISK)** |
| **4** | `baichuan-inc/Baichuan2-7B-Base` | Baichuan 2 | Baichuan Inc, Custom Code flag (`auto_map`) | 🔴 **64.75% (HIGH RISK)** |
| **5** | `EleutherAI/gpt-neox-20b` | GPT-NeoX | Legacy PyTorch `.bin` pickle weights | 🟡 **32.88% (MODERATE RISK)** |
| **6** | `bigcode/starcoder2-15b` | StarCoder2 | BigCode Org, 100% SafeTensors, Open RAIL-M | 🟢 **0.00% (LOW RISK)** |
| **7** | `01-ai/Yi-1.5-34B-Chat` | Yi 34B | 01.AI Verified, SafeTensors, Apache-2.0 | 🟢 **0.00% (LOW RISK)** |
| **8** | `HuggingFaceH4/zephyr-7b-beta` | Zephyr 7B | HuggingFace Verified Org, SafeTensors | 🟢 **0.00% (LOW RISK)** |
| **9** | `nomic-ai/nomic-embed-text-v1` | Nomic Embed | Nomic AI, Custom Code map enabled | 🔴 **64.75% (HIGH RISK)** |
| **10** | `BAAI/bge-m3` | BGE M3 | BAAI, 100% SafeTensors Embedding | 🟢 **0.00% (LOW RISK)** |

---

## ⚡ How to Run the Demo

1. Open **`http://localhost:8080/index.html`** in your browser.
2. Copy any Model ID from Section 3 above (e.g., `THUDM/glm-4-9b-chat` or `microsoft/Phi-3-mini-4k-instruct`).
3. Paste into the Model Search Bar and click **"⚡ Scan Provenance & SBOM"**.
4. Show your teacher how the system dynamically fetches the Hugging Face metadata, inspects weight files, audits package CVEs, and generates SPDX 2.3 JSON!
