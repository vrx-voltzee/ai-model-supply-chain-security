"""
Unit Tests for SBOM Generator Module
Author: VISHUNU RAJAGOPAL AN (USN: 1DS23AI063)
"""

import unittest
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.sbom_generator import SBOMGenerator

class TestSBOMGenerator(unittest.TestCase):
    def setUp(self):
        self.generator = SBOMGenerator("deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B")
        self.meta = {"publisher": "deepseek-ai", "license": "MIT"}
        self.deps = [{"package": "torch", "version": "2.1.2", "license": "BSD-3-Clause"}]

    def test_spdx_2_3_structure(self):
        spdx = self.generator.build_spdx_2_3(self.meta, self.deps)
        self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
        self.assertEqual(len(spdx["packages"]), 2)
        self.assertEqual(spdx["packages"][0]["name"], "deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B")

    def test_cyclonedx_1_4_structure(self):
        cdx = self.generator.build_cyclonedx_1_4(self.meta, self.deps)
        self.assertEqual(cdx["bomFormat"], "CycloneDX")
        self.assertEqual(cdx["specVersion"], "1.4")
        self.assertEqual(len(cdx["components"]), 1)

if __name__ == "__main__":
    unittest.main()
