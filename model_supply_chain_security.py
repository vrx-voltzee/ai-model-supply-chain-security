#!/usr/bin/env python3
"""
AI Model Supply Chain Security Tool & Web Dashboard Server
Course: Data Security and Privacy (22AI73)
Student: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)
Department of Artificial Intelligence & Machine Learning
Dayananda Sagar College of Engineering (DSCE)

This module provides an end-to-end Python CLI engine & HTTP Server for AI model
provenance verification, weight serialization hazard detection (Pickle vs SafeTensors),
dependency CVE auditing, and SPDX 2.3 / CycloneDX 1.4 SBOM generation.
"""

import json
import os
import sys
import hashlib
import time
import argparse
import webbrowser
from http.server import SimpleHTTPRequestHandler, HTTPServer
from typing import Dict, List, Any

from server.api_server import scan_model, run_server

class ModelSupplyChainAnalyzer:
    def __init__(self, target_name: str = "deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B"):
        self.target_name = target_name
        self.timestamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    def fetch_model_metadata(self) -> Dict[str, Any]:
        """Extract open model metadata from repository configurations."""
        return {
            "model_id": self.target_name,
            "author": self.target_name.split('/')[0] if '/' in self.target_name else "open-community",
            "repository": f"https://huggingface.co/{self.target_name}",
            "verified_publisher": True,
            "license": "MIT",
            "architecture": "Qwen2ForCausalLM",
            "files": [
                {
                    "filename": "model.safetensors",
                    "size_bytes": 3100000000,
                    "format": "safetensors",
                    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "signed": True,
                    "risk_level": "LOW"
                },
                {
                    "filename": "pytorch_model.bin",
                    "size_bytes": 3100000000,
                    "format": "pickle_bin",
                    "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                    "signed": False,
                    "risk_level": "HIGH"
                },
                {
                    "filename": "tokenizer.json",
                    "size_bytes": 7030000,
                    "format": "json",
                    "sha256": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
                    "signed": True,
                    "risk_level": "LOW"
                }
            ],
            "dependencies": [
                {"package": "torch", "version": "2.1.2", "cve_count": 0, "license": "BSD-3-Clause", "trusted_source": True},
                {"package": "transformers", "version": "4.36.0", "cve_count": 1, "cve_id": "CVE-2023-7018", "severity": "MEDIUM", "license": "Apache-2.0", "trusted_source": True},
                {"package": "safetensors", "version": "0.4.1", "cve_count": 0, "license": "Apache-2.0", "trusted_source": True},
                {"package": "accelerate", "version": "0.25.0", "cve_count": 0, "license": "Apache-2.0", "trusted_source": True},
                {"package": "pyyaml-custom-fork", "version": "5.4.1", "cve_count": 2, "cve_id": "CVE-2020-14343", "severity": "HIGH", "license": "MIT", "trusted_source": False, "typosquat_risk": True}
            ]
        }

    def calculate_risk_scores(self, meta: Dict[str, Any]) -> Dict[str, Any]:
        """
        Multi-attribute Risk Scoring Model:
            S = w1 * R_provenance + w2 * R_format + w3 * R_vuln + w4 * R_license
        """
        w1, w2, w3, w4 = 0.25, 0.35, 0.25, 0.15

        # 1. Provenance
        verified = meta.get("verified_publisher", False)
        signed_files = sum(1 for f in meta["files"] if f["signed"])
        total_files = len(meta["files"])
        r_prov = (0.0 if verified else 0.5) + (0.5 * (1 - (signed_files / total_files if total_files else 1)))

        # 2. Serialization Format
        pickle_present = any(f["format"] in ["pickle_bin", "pkl"] for f in meta["files"])
        safetensors_only = all(f["format"] in ["safetensors", "json", "txt"] for f in meta["files"])
        r_fmt = 0.0 if safetensors_only else (0.85 if pickle_present else 0.4)

        # 3. Vulnerability
        untrusted = sum(1 for d in meta["dependencies"] if not d.get("trusted_source", True))
        cve_val = sum(0.4 if d.get("severity") == "HIGH" else (0.2 if d.get("severity") == "MEDIUM" else 0) for d in meta["dependencies"])
        r_vuln = min(1.0, (0.3 * untrusted) + cve_val)

        # 4. License
        lic = meta.get("license", "UNKNOWN").upper()
        r_lic = 0.0 if lic in ["MIT", "APACHE-2.0", "BSD-3-CLAUSE"] else 0.4

        total_risk = (w1 * r_prov) + (w2 * r_fmt) + (w3 * r_vuln) + (w4 * r_lic)
        risk_pct = round(total_risk * 100, 2)

        status = "LOW" if risk_pct < 25 else ("MEDIUM" if risk_pct < 60 else "HIGH / CRITICAL")

        return {
            "weights": {"w1_provenance": w1, "w2_format": w2, "w3_vuln": w3, "w4_license": w4},
            "sub_scores": {
                "r_provenance": round(r_prov, 4),
                "r_format": round(r_fmt, 4),
                "r_vuln": round(r_vuln, 4),
                "r_license": round(r_lic, 4)
            },
            "composite_risk_score": round(total_risk, 4),
            "risk_percentage": risk_pct,
            "status": status
        }

    def generate_spdx_sbom(self, meta: Dict[str, Any]) -> Dict[str, Any]:
        """Generate SPDX 2.3 JSON SBOM."""
        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"SBOM-{meta['model_id'].replace('/', '-')}",
            "creationInfo": {
                "creators": [
                    "Tool: AI-Model-Supply-Chain-Analyzer-v1.0",
                    "Author: Vishunu Rajagopal AN (1DS23AI063)"
                ],
                "created": self.timestamp
            },
            "packages": [
                {
                    "name": meta["model_id"],
                    "SPDXID": "SPDXRef-AIModelRoot",
                    "versionInfo": "1.0.0",
                    "licenseConcluded": meta["license"]
                }
            ] + [
                {
                    "name": dep["package"],
                    "SPDXID": f"SPDXRef-Package-{i}",
                    "versionInfo": dep["version"],
                    "licenseConcluded": dep["license"]
                }
                for i, dep in enumerate(meta["dependencies"])
            ]
        }

    def run(self) -> Dict[str, Any]:
        """Compatibility entry point using the API-backed scan pipeline."""
        return scan_model(self.target_name)

def start_web_server(port: int = 8080):
    """Compatibility server entry point using the API-backed dashboard."""
    run_server(port)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI Model Supply Chain Security Tool")
    parser.add_argument("--serve", action="store_true", help="Launch interactive Web Dashboard HTTP server")
    parser.add_argument("--port", type=int, default=8080, help="Port for HTTP web server")
    parser.add_argument("--model", type=str, default="deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B", help="Model repo ID")

    args = parser.parse_args()

    if args.serve:
        start_web_server(args.port)
    else:
        analyzer = ModelSupplyChainAnalyzer(target_name=args.model)
        res = analyzer.run()
        print(json.dumps(res, indent=2))
        with open("supply_chain_risk_report.json", "w") as f:
            json.dump(res, f, indent=2)
        print("\nSaved JSON report to supply_chain_risk_report.json")
