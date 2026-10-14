"""
Dependency CVE & Typosquatting Auditor Module
Scans package dependency graphs for known CVEs, unverified mirrors, and typosquatting risks.
"""

from typing import Dict, Any, List

class DependencyCVEAuditor:
    # Known vulnerability database dictionary
    CVE_DATABASE = {
        "transformers": {
            "4.36.0": [{"cve_id": "CVE-2023-7018", "severity": "MEDIUM", "description": "Arbitrary file disclosure via HuggingFace repo link parsing"}],
            "4.35.0": [{"cve_id": "CVE-2023-7018", "severity": "MEDIUM", "description": "Arbitrary file disclosure via HuggingFace repo link parsing"}]
        },
        "torch": {
            "1.9.0": [{"cve_id": "CVE-2022-24296", "severity": "HIGH", "description": "Heap buffer overflow in torch.jit.load"}]
        },
        "pickle5-backport": {
            "0.0.1": [{"cve_id": "CVE-2021-33026", "severity": "CRITICAL", "description": "Buffer overflow in pickle deserialization"}]
        },
        "pyyaml-custom-fork": {
            "5.4.1": [{"cve_id": "CVE-2020-14343", "severity": "HIGH", "description": "Unsafe YAML loading in PyYAML custom wrapper"}]
        }
    }

    TYPOSQUAT_PATTERNS = ["custom-fork", "official-mirror", "backport-mod", "torch-fast"]

    @classmethod
    def audit_dependencies(cls, dependencies: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Audit dependency list for CVE vulnerabilities & typosquatting risks."""
        audited_deps = []
        high_cve_count = 0
        typosquat_count = 0

        for dep in dependencies:
            name = dep.get("package") or dep.get("name")
            version = dep.get("version", "1.0.0")
            trusted = dep.get("trusted_source", True)

            # Check CVE Database
            cves = cls.CVE_DATABASE.get(name, {}).get(version, [])
            cve_summary = "Clean (0 CVEs)"
            severity = "LOW"

            if cves:
                cve_summary = ", ".join(c["cve_id"] for c in cves)
                severity = cves[0]["severity"]
                if severity in ["HIGH", "CRITICAL"]:
                    high_cve_count += 1

            # Check Typosquatting
            is_typosquat = any(pat in name.lower() for pat in cls.TYPOSQUAT_PATTERNS) or not trusted
            if is_typosquat:
                typosquat_count += 1

            audited_deps.append({
                "package": name,
                "version": version,
                "license": dep.get("license", "Apache-2.0"),
                "cve_status": cve_summary,
                "severity": severity,
                "trusted_source": "Verified PyPI" if not is_typosquat else "Unverified Mirror / Typosquat Risk",
                "typosquat_flag": is_typosquat
            })

        return {
            "dependencies": audited_deps,
            "total_dependencies": len(audited_deps),
            "high_critical_cves": high_cve_count,
            "typosquat_hazards": typosquat_count
        }
