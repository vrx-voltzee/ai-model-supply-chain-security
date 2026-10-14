"""
Mathematical Risk Scoring Engine Module
Computes dynamic multi-attribute weighted linear risk score:
    S = w1 * R_provenance + w2 * R_format + w3 * R_vuln + w4 * R_license
"""

from typing import Dict, Any

class RiskEngine:
    DEFAULT_WEIGHTS = {
        "w1_provenance": 0.25,
        "w2_format": 0.35,
        "w3_vuln": 0.25,
        "w4_license": 0.15
    }

    def __init__(self, custom_weights: Dict[str, float] = None):
        self.weights = custom_weights or self.DEFAULT_WEIGHTS

    def evaluate_risk(self, provenance_data: Dict[str, Any], weight_files: list, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate composite supply chain risk score dynamically based on real model properties."""
        w1 = self.weights["w1_provenance"]
        w2 = self.weights["w2_format"]
        w3 = self.weights["w3_vuln"]
        w4 = self.weights["w4_license"]

        # 1. Provenance Sub-Score (R_prov)
        verified = provenance_data.get("verified_publisher", False)
        signed_ratio = provenance_data.get("signed_file_ratio", 0.0)
        
        if verified and signed_ratio >= 0.8:
            r_prov = 0.00
        elif verified:
            r_prov = 0.15
        else:
            r_prov = 0.60 + (0.40 * (1.0 - signed_ratio))

        # 2. Serialization Format Sub-Score (R_format) plus opcode evidence
        has_pickle = provenance_data.get("has_pickle_hazard", False) or any(f.get("format") in ["pickle_bin", "pkl"] for f in weight_files)
        all_safetensors = all(f.get("format") in ["safetensors", "json"] for f in weight_files) and not has_pickle
        trust_remote_code = provenance_data.get("trust_remote_code", False)
        pickle_files = [f for f in weight_files if f.get("format") in ["pickle_bin", "pkl"] or f.get("opcode_analysis")]
        analyzed = [f for f in pickle_files if f.get("opcode_analysis", {}).get("analysis_status") == "completed"]
        metadata_only = [f for f in pickle_files if f.get("opcode_analysis", {}).get("analysis_status") == "metadata_only"]
        suspicious = [c for f in pickle_files for c in f.get("opcode_analysis", {}).get("suspicious_callables", [])]
        severities = [f.get("opcode_analysis", {}).get("severity") for f in pickle_files]
        highest_opcode_severity = "HIGH" if "HIGH" in severities else ("MEDIUM" if "MEDIUM" in severities else ("UNKNOWN" if "UNKNOWN" in severities else "LOW"))

        if trust_remote_code:
            r_fmt = 1.00 # Executes arbitrary Python code from repository
        elif all_safetensors:
            r_fmt = 0.00
        elif has_pickle:
            r_fmt = 1.00 if suspicious else (0.60 if analyzed else 0.85)
        else:
            r_fmt = 0.40

        # 3. Vulnerability Sub-Score (R_vuln)
        high_cves = cve_data.get("high_critical_cves", 0)
        typosquats = cve_data.get("typosquat_hazards", 0)
        total_deps = cve_data.get("total_dependencies", 1)
        
        if high_cves > 0 or typosquats > 0:
            r_vuln = min(1.0, (0.45 * high_cves) + (0.35 * typosquats))
        else:
            # Check if any medium CVE exists
            has_medium = any(d.get("severity") == "MEDIUM" for d in cve_data.get("dependencies", []))
            r_vuln = 0.20 if has_medium else 0.00

        # 4. License Sub-Score (R_license)
        lic = str(provenance_data.get("license", "UNKNOWN")).upper()
        if lic in ["MIT", "APACHE-2.0", "BSD-3-CLAUSE"]:
            r_lic = 0.00
        elif "LLAMA" in lic or "GEMMA" in lic:
            r_lic = 0.15
        elif "GPL" in lic:
            r_lic = 0.60
        else:
            r_lic = 0.45

        composite = (w1 * r_prov) + (w2 * r_fmt) + (w3 * r_vuln) + (w4 * r_lic)
        risk_pct = round(composite * 100, 2)

        if risk_pct < 25:
            category = "LOW RISK"
            color = "#34d399"
        elif risk_pct < 60:
            category = "MODERATE RISK"
            color = "#fbbf24"
        else:
            category = "HIGH / CRITICAL RISK"
            color = "#f43f5e"

        recommendation = "CONTINUE REVIEW" if risk_pct < 25 else ("REMEDIATE OR ISOLATE" if risk_pct < 60 else "BLOCK OR ISOLATE")
        if suspicious:
            recommendation = "BLOCK OR ISOLATE"

        return {
            "weights": self.weights,
            "sub_scores": {
                "r_provenance": round(r_prov, 4),
                "r_format": round(r_fmt, 4),
                "r_vuln": round(r_vuln, 4),
                "r_license": round(r_lic, 4)
            },
            "composite_score": round(composite, 4),
            "risk_percentage": risk_pct,
            "risk_category": category,
            "color_code": color,
            "format_evidence": {
                "pickle_files": len(pickle_files),
                "opcode_analyzed_files": len(analyzed),
                "metadata_only_files": len(metadata_only),
                "suspicious_callable_count": len(suspicious),
                "highest_opcode_severity": highest_opcode_severity,
            },
            "deployment_recommendation": recommendation,
        }
