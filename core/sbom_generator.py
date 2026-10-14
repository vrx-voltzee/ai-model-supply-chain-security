"""
Software Bill of Materials (SBOM) Generator Module
Compiles machine-readable SPDX 2.3 and CycloneDX 1.4 standard JSON specifications.
"""

import hashlib
import json
import time
from typing import Dict, Any, List

class SBOMGenerator:
    def __init__(self, model_id: str, author: str = "Vishunu Rajagopal AN"):
        self.model_id = model_id
        self.author = author
        self.timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def build_spdx_2_3(self, model_meta: Dict[str, Any], deps: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Compile SPDX 2.3 JSON specification."""
        doc_name = f"SBOM-{self.model_id.replace('/', '-')}"
        doc_namespace = f"https://spdx.org/spdxdocs/{doc_name}-{hashlib.md5(self.model_id.encode()).hexdigest()[:8]}"

        spdx = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": doc_name,
            "documentNamespace": doc_namespace,
            "creationInfo": {
                "creators": [
                    f"Tool: AI-Model-Supply-Chain-Analyzer-v1.0",
                    f"Organization: DSCE AIML Dept",
                    f"Person: {self.author} (1DS23AI063)"
                ],
                "created": self.timestamp
            },
            "packages": [
                {
                    "name": self.model_id,
                    "SPDXID": "SPDXRef-ModelRoot",
                    "versionInfo": "1.0.0",
                    "supplier": f"Organization: {model_meta.get('publisher', 'open-community')}",
                    "downloadLocation": f"https://huggingface.co/{self.model_id}",
                    "filesAnalyzed": True,
                    "licenseConcluded": model_meta.get("license", "MIT")
                }
            ],
            "relationships": []
        }

        for idx, dep in enumerate(deps):
            pkg_id = f"SPDXRef-Package-{idx+1}-{dep['package']}"
            spdx["packages"].append({
                "name": dep["package"],
                "SPDXID": pkg_id,
                "versionInfo": dep["version"],
                "licenseConcluded": dep["license"],
                "downloadLocation": f"https://pypi.org/project/{dep['package']}/{dep['version']}/"
            })
            spdx["relationships"].append({
                "spdxElementId": "SPDXRef-ModelRoot",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": pkg_id
            })

        return spdx

    def build_cyclonedx_1_4(self, model_meta: Dict[str, Any], deps: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Compile CycloneDX 1.4 JSON specification."""
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "serialNumber": f"urn:uuid:{hashlib.sha256(self.model_id.encode()).hexdigest()[:32]}",
            "version": 1,
            "metadata": {
                "timestamp": self.timestamp,
                "tools": [
                    {"vendor": "DSCE AIML", "name": "AI-Model-Supply-Chain-Analyzer", "version": "1.0.0"}
                ],
                "component": {
                    "type": "machine-learning-model",
                    "name": self.model_id,
                    "version": "1.0.0",
                    "licenses": [{"license": {"id": model_meta.get("license", "MIT")}}]
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": d["package"],
                    "version": d["version"],
                    "licenses": [{"license": {"id": d["license"]}}]
                }
                for d in deps
            ]
        }
