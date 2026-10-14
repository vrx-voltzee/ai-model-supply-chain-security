"""
Unit Tests for Risk Engine Module
Author: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)
"""

import unittest
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.risk_engine import RiskEngine

class TestRiskEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine()

    def test_low_risk_scenario(self):
        prov = {"verified_publisher": True, "signed_file_ratio": 1.0, "license": "MIT"}
        files = [{"format": "safetensors"}]
        cve = {"high_critical_cves": 0, "typosquat_hazards": 0}

        risk = self.engine.evaluate_risk(prov, files, cve)
        self.assertEqual(risk["risk_category"], "LOW RISK")
        self.assertLess(risk["risk_percentage"], 25.0)

    def test_high_risk_scenario(self):
        prov = {"verified_publisher": False, "signed_file_ratio": 0.0, "license": "UNKNOWN"}
        files = [{"format": "pickle_bin"}]
        cve = {"high_critical_cves": 2, "typosquat_hazards": 1}

        risk = self.engine.evaluate_risk(prov, files, cve)
        self.assertEqual(risk["risk_category"], "HIGH / CRITICAL RISK")
        self.assertGreaterEqual(risk["risk_percentage"], 60.0)

    def test_opcode_evidence_adds_high_risk_recommendation(self):
        prov = {"verified_publisher": True, "signed_file_ratio": 1.0, "license": "MIT"}
        files = [{
            "format": "pickle_bin",
            "opcode_analysis": {
                "analysis_status": "completed",
                "severity": "HIGH",
                "suspicious_callables": ["posix.system"],
            },
        }]
        risk = self.engine.evaluate_risk(prov, files, {"high_critical_cves": 0, "typosquat_hazards": 0})
        self.assertEqual(risk["sub_scores"]["r_format"], 1.0)
        self.assertEqual(risk["deployment_recommendation"], "BLOCK OR ISOLATE")
        self.assertEqual(risk["format_evidence"]["suspicious_callable_count"], 1)

    def test_metadata_only_pickle_is_distinguished(self):
        prov = {"verified_publisher": True, "signed_file_ratio": 1.0, "license": "MIT"}
        files = [{
            "format": "pickle_bin",
            "opcode_analysis": {"analysis_status": "metadata_only", "severity": "UNKNOWN"},
        }]
        risk = self.engine.evaluate_risk(prov, files, {"high_critical_cves": 0, "typosquat_hazards": 0})
        self.assertEqual(risk["format_evidence"]["metadata_only_files"], 1)
        self.assertEqual(risk["format_evidence"]["opcode_analyzed_files"], 0)
        self.assertEqual(risk["deployment_recommendation"], "REMEDIATE OR ISOLATE")

if __name__ == "__main__":
    unittest.main()
