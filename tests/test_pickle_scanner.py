"""
Unit Tests for Pickle Security Scanner Module
Author: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)
"""

import unittest
import sys
import os
from unittest.mock import patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.pickle_scanner import PickleSecurityScanner

class TestPickleScanner(unittest.TestCase):
    def test_safe_pickle_opcode_analysis_is_static_and_complete(self):
        analysis = PickleSecurityScanner.analyze_pickle_opcodes(b"(K\x01K\x02t.")
        self.assertFalse(analysis["executed"])
        self.assertEqual(analysis["analysis_status"], "completed")
        self.assertEqual(analysis["suspicious_callables"], [])
        self.assertEqual(analysis["severity"], "LOW")
        self.assertGreater(analysis["opcode_count"], 0)

    def test_high_risk_global_is_extracted_from_pickle_opcodes(self):
        analysis = PickleSecurityScanner.analyze_pickle_opcodes(b"cposix\nsystem\np0\n.")
        self.assertFalse(analysis["executed"])
        self.assertIn("posix.system", analysis["suspicious_callables"])
        self.assertEqual(analysis["severity"], "HIGH")
        self.assertTrue(any("posix.system" in item for item in analysis["evidence"]))

    def test_malformed_pickle_is_uncertain_not_safe(self):
        analysis = PickleSecurityScanner.analyze_pickle_opcodes(b"cposix\nsystem")
        self.assertFalse(analysis["executed"])
        self.assertEqual(analysis["analysis_status"], "malformed_or_unavailable")
        self.assertEqual(analysis["severity"], "UNKNOWN")
        self.assertTrue(analysis["warnings"])

    @patch("pickle.loads", side_effect=AssertionError("deserialization must not run"))
    def test_opcode_analysis_never_deserializes(self, mocked_loads):
        analysis = PickleSecurityScanner.analyze_pickle_opcodes(b"cposix\nsystem\np0\n.")
        self.assertFalse(analysis["executed"])
        mocked_loads.assert_not_called()

    def test_file_level_pickle_without_bytes_is_metadata_only(self):
        result = PickleSecurityScanner.audit_weight_file("model.bin", "pickle_bin")
        self.assertEqual(result["opcode_analysis"]["analysis_status"], "metadata_only")
        self.assertFalse(result["opcode_analysis"]["executed"])

    def test_safetensors_format_is_safe(self):
        res = PickleSecurityScanner.audit_weight_file("model.safetensors", "safetensors")
        self.assertTrue(res["is_safe"])
        self.assertEqual(res["hazard_level"], "LOW")

    def test_pickle_bin_format_is_hazardous(self):
        res = PickleSecurityScanner.audit_weight_file("pytorch_model.bin", "pickle_bin")
        self.assertFalse(res["is_safe"])
        self.assertEqual(res["hazard_level"], "HIGH")

    def test_raw_pickle_bytes_detection(self):
        # Construct a byte stream simulating GLOBAL os system call
        raw_pickle = b"cposix\nsystem\np0\n(S'echo exploit'\ntR."
        scan_res = PickleSecurityScanner.scan_raw_pickle_bytes(raw_pickle)
        self.assertTrue(scan_res["is_malicious"])

if __name__ == "__main__":
    unittest.main()
