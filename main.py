#!/usr/bin/env python3
"""
AI Model Supply Chain Security Tool - Main Entry Point
Course: Data Security and Privacy (22AI73)
Student: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)
Department of Artificial Intelligence & Machine Learning
Dayananda Sagar College of Engineering (DSCE)

Usage:
  python3 main.py --serve          # Launch REST API Server & Web UI Application
  python3 main.py --scan <model>  # Execute CLI Model Provenance & SBOM Audit
  python3 main.py --test           # Execute Unit Test Suite
"""

import argparse
import json
import sys
import unittest

from core.provenance import ProvenanceAuditor
from core.pickle_scanner import PickleSecurityScanner
from core.cve_auditor import DependencyCVEAuditor
from core.sbom_generator import SBOMGenerator
from core.risk_engine import RiskEngine
from server.api_server import run_server, scan_model

def run_cli_scan(model_id: str):
    print("==================================================================")
    print("   🛡️ AI MODEL SUPPLY CHAIN SECURITY & PROVENANCE AUDIT ENGINE   ")
    print("==================================================================")
    print(f"Student: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)")
    print(f"Target Model: {model_id}\n")

    report = scan_model(model_id)
    prov = report["provenance"]
    print(f"[+] Provenance Audit:")
    print(f"    Publisher: {prov['publisher']} (Verified: {prov['verified_publisher']})")
    print(f"    License: {prov['license']} | Evidence: {report['data_source']}")
    print(f"    Repository status: {prov.get('repository_status', 'unknown')}")

    # 2. Weight Serialization Audit
    print(f"\n[+] Weight Serialization Hazard Audit:")
    for w in report["weight_audits"]:
        status_icon = "✅" if w["is_safe"] else "🚨"
        print(f"    {status_icon} File: {w['filename']} | Format: {w['format']} | Hazard: {w['hazard_level']}")

    evidence = report["risk_assessment"]["format_evidence"]
    callables = [
        name for w in report["weight_audits"]
        for name in w.get("opcode_analysis", {}).get("suspicious_callables", [])
    ]
    print("\n[+] Pickle Opcode Evidence:")
    print(f"    Files analysed: {evidence['opcode_analyzed_files']}")
    print(f"    Metadata-only files: {evidence['metadata_only_files']}")
    print(f"    Suspicious callables: {', '.join(callables) if callables else 'None'}")
    print(f"    Highest severity: {evidence['highest_opcode_severity']}")
    print("    Execution performed: NO")
    print(f"    Recommendation: {report['risk_assessment']['deployment_recommendation']}")

    # 3. Dependency CVE Audit
    cve_res = report["cve_audit"]
    print(f"\n[+] Dependency CVE Audit:")
    print(f"    Total Dependencies: {cve_res['total_dependencies']}")
    print(f"    High/Critical CVEs: {cve_res['high_critical_cves']}")
    print(f"    Typosquatting Hazards: {cve_res['typosquat_hazards']}")

    # 4. Mathematical Risk Evaluation
    risk_engine = RiskEngine()
    risk = report["risk_assessment"]
    print(f"\n[+] Composite Risk Evaluation:")
    print(f"    Score: {risk['risk_percentage']}% ({risk['risk_category']})")
    for k, v in risk["sub_scores"].items():
        print(f"    - {k}: {v}")

    # 5. SBOM Generation
    spdx = report["spdx_sbom"]
    print(f"\n[+] SPDX 2.3 SBOM Generated: {spdx['name']} (Packages: {len(spdx['packages'])})")

    output_filename = "supply_chain_risk_report.json"
    with open(output_filename, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[✓] Full Report JSON saved to: {output_filename}")
    print("==================================================================")

def run_tests():
    print("Running Unit Test Suite...")
    loader = unittest.TestLoader()
    suite = loader.discover("tests")
    runner = unittest.TextTestRunner(verbosity=2)
    runner.run(suite)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI Model Supply Chain Security Tool")
    parser.add_argument("--serve", action="store_true", help="Launch API Server and Web UI Application")
    parser.add_argument("--port", type=int, default=8080, help="Port for API Server (Default: 8080)")
    parser.add_argument("--scan", type=str, default="deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B", help="Model ID to scan in CLI mode")
    parser.add_argument("--test", action="store_true", help="Run Unit Test Suite")

    args = parser.parse_args()

    if args.serve:
        run_server(args.port)
    elif args.test:
        run_tests()
    else:
        run_cli_scan(args.scan)
