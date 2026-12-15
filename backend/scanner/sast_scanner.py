"""SAST scanner for injection risks and weak validation / configuration issues."""

import re
from typing import Any, Dict, List

from backend.scanner.rules import get_rules_by_category


def scan_sast(file_path: str, lines: List[str], language: str) -> List[Dict[str, Any]]:
    """Scan lines of a source file for injection and weak validation patterns."""
    findings: List[Dict[str, Any]] = []
    target_rules = (
        get_rules_by_category("Injection risk")
        + get_rules_by_category("Weak validation")
    )

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for rule in target_rules:
            if language not in rule["languages"] or not rule["regex"]:
                continue
            if re.search(rule["regex"], line):
                findings.append(
                    {
                        "rule_id": rule["id"],
                        "title": rule["title"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "file_path": file_path,
                        "line_no": line_no,
                        "snippet": stripped[:200],
                        "language": language,
                    }
                )
    return findings
