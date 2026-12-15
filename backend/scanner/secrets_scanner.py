"""Scanner for hard-coded secrets with automatic value masking."""

import re
from typing import Any, Dict, List

from backend.scanner.rules import get_rules_by_category


def mask_secret_value(secret: str) -> str:
    """Keep only the first 3 characters of a secret and mask the rest."""
    if len(secret) <= 3:
        return "****"
    return secret[:3] + "****"


def mask_line(line: str, match: re.Match, secret_group: int = 1) -> str:
    """Replace the matched secret inside a code line with its masked version."""
    try:
        secret = match.group(secret_group)
        start, end = match.span(secret_group)
    except IndexError:
        secret = match.group(0)
        start, end = match.span(0)

    masked_line = line[:start] + mask_secret_value(secret) + line[end:]
    return masked_line.strip()[:200]


def scan_secrets(file_path: str, lines: List[str], language: str) -> List[Dict[str, Any]]:
    """Scan lines of a file for hard-coded secrets and return masked findings."""
    findings: List[Dict[str, Any]] = []
    secret_rules = get_rules_by_category("Hard-coded secret")

    for line_no, line in enumerate(lines, start=1):
        for rule in secret_rules:
            if language not in rule["languages"] or not rule["regex"]:
                continue
            match = re.search(rule["regex"], line)
            if match:
                secret_group = rule.get("secret_group", 0)
                findings.append(
                    {
                        "rule_id": rule["id"],
                        "title": rule["title"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "file_path": file_path,
                        "line_no": line_no,
                        "snippet": mask_line(line, match, secret_group),
                        "language": language,
                    }
                )
    return findings
