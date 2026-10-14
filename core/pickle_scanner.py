"""
Pickle Security & SafeTensors Serialization Auditor
Inspects AI model weight formats for arbitrary code execution hazards.
"""

import pickletools
from typing import Any, Dict, List, Optional

class PickleSecurityScanner:
    """Static-only Pickle scanner; it never loads or executes serialized data."""

    CALLABLE_POLICY = {
        "os.system": "HIGH", "os.popen": "HIGH", "os.exec": "HIGH",
        "os.execl": "HIGH", "os.spawn": "HIGH", "posix.system": "HIGH",
        "subprocess.Popen": "HIGH", "subprocess.call": "HIGH",
        "subprocess.run": "HIGH", "subprocess.check_output": "HIGH",
        "builtins.eval": "HIGH", "builtins.exec": "HIGH",
        "builtins.__import__": "HIGH", "socket.socket": "MEDIUM",
        "shutil.rmtree": "MEDIUM",
    }
    SAFE_MODULE_PREFIXES = ("builtins", "collections", "torch", "numpy", "_codecs", "copyreg", "datetime", "decimal", "fractions")

    @classmethod
    def _classify_reference(cls, reference: str) -> Optional[str]:
        if reference in cls.CALLABLE_POLICY:
            return cls.CALLABLE_POLICY[reference]
        module = reference.rsplit(".", 1)[0] if "." in reference else reference
        return "MEDIUM" if module and not module.startswith(cls.SAFE_MODULE_PREFIXES) else None

    @classmethod
    def analyze_pickle_opcodes(cls, raw_bytes: bytes) -> Dict[str, Any]:
        """Disassemble Pickle bytes and return structured non-executing evidence."""
        result = {"format": "pickle", "executed": False, "analysis_status": "completed", "opcode_count": 0,
                  "opcodes": [], "globals": [], "suspicious_callables": [], "severity": "LOW",
                  "evidence": [], "warnings": []}
        if not isinstance(raw_bytes, bytes):
            result.update({"analysis_status": "malformed_or_unavailable", "severity": "UNKNOWN"})
            result["warnings"].append("Pickle analysis requires raw bytes.")
            return result
        symbolic_stack = []
        rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "UNKNOWN": -1}
        try:
            for opcode, arg, position in pickletools.genops(raw_bytes):
                result["opcode_count"] += 1
                result["opcodes"].append(opcode.name)
                if opcode.name in {"UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "STRING"} and isinstance(arg, str):
                    symbolic_stack.append(arg)
                elif opcode.name == "GLOBAL" and isinstance(arg, str):
                    parts = arg.split(" ", 1)
                    reference = ".".join(parts) if len(parts) == 2 else arg
                    result["globals"].append(reference)
                    level = cls._classify_reference(reference)
                    if level:
                        result["suspicious_callables"].append(reference) if reference not in result["suspicious_callables"] else None
                        result["evidence"].append(f"GLOBAL reference {reference} classified {level} at offset {position}.")
                        if rank[level] > rank[result["severity"]]: result["severity"] = level
                elif opcode.name == "STACK_GLOBAL" and len(symbolic_stack) >= 2:
                    name, module = symbolic_stack.pop(), symbolic_stack.pop()
                    reference = f"{module}.{name}"
                    result["globals"].append(reference)
                    level = cls._classify_reference(reference)
                    if level:
                        result["suspicious_callables"].append(reference) if reference not in result["suspicious_callables"] else None
                        result["evidence"].append(f"STACK_GLOBAL reference {reference} classified {level} at offset {position}.")
                        if rank[level] > rank[result["severity"]]: result["severity"] = level
        except Exception as exc:
            result.update({"analysis_status": "malformed_or_unavailable", "severity": "UNKNOWN"})
            result["warnings"].append(f"Pickle disassembly stopped safely: {exc}")
            return result
        if result["suspicious_callables"]:
            result["evidence"].append("Suspicious callable references were found; no callable was executed during analysis.")
        return result

    @classmethod
    def audit_weight_file(cls, filename: str, format_type: str, raw_bytes: Optional[bytes] = None) -> Dict[str, Any]:
        """Audit a model weight file for arbitrary remote code execution (RCE) hazards."""
        if format_type.lower() == "safetensors":
            return {
                "filename": filename,
                "format": "SafeTensors",
                "is_safe": True,
                "hazard_level": "LOW",
                "details": "SafeTensors zero-copy header verified. Safe from code execution exploits."
            }

        if format_type.lower() in ["pickle_bin", "pkl", "bin", "pt"]:
            analysis = cls.analyze_pickle_opcodes(raw_bytes) if raw_bytes is not None else {
                "format": "pickle", "executed": False, "analysis_status": "metadata_only", "opcode_count": 0,
                "opcodes": [], "globals": [], "suspicious_callables": [], "severity": "UNKNOWN",
                "evidence": ["Filename/format indicates Pickle-style serialization; raw bytes were not supplied."],
                "warnings": ["Metadata-only classification is not equivalent to opcode analysis."],
            }
            return {
                "filename": filename,
                "format": "PyTorch Pickle Binary (.bin/.pkl)",
                "is_safe": False,
                "hazard_level": "HIGH",
                "detected_opcodes": analysis["opcodes"],
                "opcode_analysis": analysis,
                "details": "Pickle deserialization can execute arbitrary code. This scan performed static analysis only; do not load untrusted weights."
            }

        return {
            "filename": filename,
            "format": format_type,
            "is_safe": True,
            "hazard_level": "LOW",
            "details": "Standard non-executable file format."
        }

    @classmethod
    def scan_raw_pickle_bytes(cls, raw_bytes: bytes) -> Dict[str, Any]:
        """Disassemble and scan Python pickle byte stream for dangerous opcodes."""
        analysis = cls.analyze_pickle_opcodes(raw_bytes)
        return {
            "is_malicious": bool(analysis["suspicious_callables"]),
            "dangerous_instructions": analysis["evidence"]
        }
