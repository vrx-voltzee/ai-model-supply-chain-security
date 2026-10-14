import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.provenance import ProvenanceAuditor, validate_model_id
from server import api_server


class TestScanPipeline(unittest.TestCase):
    def test_model_id_must_be_huggingface_owner_and_name(self):
        self.assertEqual(validate_model_id("mistralai/Mistral-7B-v0.1"), "mistralai/Mistral-7B-v0.1")
        with self.assertRaises(ValueError):
            validate_model_id("not-a-repository")
        with self.assertRaises(ValueError):
            validate_model_id("../secrets/model")

    def test_live_metadata_preserves_lfs_hash_and_size(self):
        auditor = ProvenanceAuditor("acme/demo")
        auditor.fetch_hf_api_metadata = lambda: {
            "tags": ["license:apache-2.0"],
            "siblings": [
                {"rfilename": "model.safetensors", "size": 2048, "lfs": {"oid": "a" * 64}},
                {"rfilename": "config.json", "size": 120},
            ],
        }
        result = auditor.audit_provenance()
        self.assertEqual(result["data_source"], "live_hf_api")
        self.assertEqual(result["files"][0]["sha256"], "a" * 64)
        self.assertEqual(result["files"][0]["size_bytes"], 2048)
        self.assertEqual(result["license"], "APACHE-2.0")

    def test_scan_result_has_all_report_sections_and_explicit_fallback(self):
        with patch.object(ProvenanceAuditor, "fetch_hf_api_metadata", return_value=None):
            result = api_server.scan_model("unknown-publisher/unsafe-legacy-bert")
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data_source"], "offline_heuristic")
        self.assertEqual(result["provenance"]["repository_status"], "unavailable")
        for key in ("weight_audits", "cve_audit", "risk_assessment", "findings", "spdx_sbom", "cyclonedx_sbom"):
            self.assertIn(key, result)
        self.assertGreaterEqual(result["risk_assessment"]["risk_percentage"], 60)
        json.dumps(result)

    def test_weight_audit_carries_provenance_evidence_fields(self):
        auditor_payload = {
            "tags": ["license:mit"],
            "siblings": [{"rfilename": "model.safetensors", "size": 512, "lfs": {"oid": "b" * 64}}],
        }
        with patch.object(ProvenanceAuditor, "fetch_hf_api_metadata", return_value=auditor_payload):
            result = api_server.scan_model("acme/demo")
        self.assertEqual(result["weight_audits"][0]["sha256"], "b" * 64)
        self.assertEqual(result["weight_audits"][0]["size_bytes"], 512)

    def test_pipeline_exposes_opcode_evidence_and_recommendation(self):
        with patch.object(ProvenanceAuditor, "fetch_hf_api_metadata", return_value=None):
            result = api_server.scan_model("unknown-publisher/unsafe-legacy-bert")
        self.assertIn("opcode_analysis", result["weight_audits"][0])
        self.assertIn("format_evidence", result["risk_assessment"])
        self.assertEqual(result["risk_assessment"]["deployment_recommendation"], "BLOCK OR ISOLATE")
        self.assertIn("files", result)
        self.assertIn("dependencies", result)
        self.assertIn("sbom", result)
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
