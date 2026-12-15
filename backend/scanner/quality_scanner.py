"""Code quality scanner for TODO comments, debug prints, and oversized blocks."""

import re
from typing import Any, Dict, List

from backend.scanner.rules import get_rules_by_category

MAX_FILE_LINES = 500
MAX_FUNCTION_LINES = 80


def _find_long_function(lines: List[str], language: str) -> int | None:
    """Return starting line number if a function-like block exceeds MAX_FUNCTION_LINES."""
    if language == "python":
        func_pattern = re.compile(r"^(\s*)def\s+\w+\s*\(")
        for idx, line in enumerate(lines):
            match = func_pattern.match(line)
            if not match:
                continue
            base_indent = len(match.group(1))
            block_len = 1
            for inner in lines[idx + 1 :]:
                if inner.strip() and not inner.lstrip().startswith("#"):
                    indent = len(inner) - len(inner.lstrip())
                    if indent <= base_indent:
                        break
                block_len += 1
            if block_len > MAX_FUNCTION_LINES:
                return idx + 1
    return None


def scan_quality(file_path: str, lines: List[str], language: str) -> List[Dict[str, Any]]:
    """Check source file for quality rules (TODOs, debug leftovers, long files)."""
    findings: List[Dict[str, Any]] = []
    quality_rules = get_rules_by_category("Code quality")

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for rule in quality_rules:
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

    # Structural check for QUAL002 (very long file or long function)
    qual002 = next((r for r in quality_rules if r["id"] == "QUAL002"), None)
    if qual002 and language in qual002["languages"]:
        if len(lines) > MAX_FILE_LINES:
            findings.append(
                {
                    "rule_id": "QUAL002",
                    "title": qual002["title"],
                    "category": qual002["category"],
                    "severity": qual002["severity"],
                    "file_path": file_path,
                    "line_no": 1,
                    "snippet": f"File has {len(lines)} lines (limit: {MAX_FILE_LINES})",
                    "language": language,
                }
            )
        else:
            long_fn_line = _find_long_function(lines, language)
            if long_fn_line is not None:
                findings.append(
                    {
                        "rule_id": "QUAL002",
                        "title": qual002["title"],
                        "category": qual002["category"],
                        "severity": qual002["severity"],
                        "file_path": file_path,
                        "line_no": long_fn_line,
                        "snippet": lines[long_fn_line - 1].strip()[:200],
                        "language": language,
                    }
                )

    return findings
