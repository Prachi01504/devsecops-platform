"""Audit engine that walks project files and runs all security & quality scanners."""

import os
import time
from typing import Any, Dict, List

from backend.config import settings
from backend.scanner.dependency_scanner import scan_dependencies
from backend.scanner.quality_scanner import scan_quality
from backend.scanner.rules import EXTENSION_LANGUAGE_MAP
from backend.scanner.sast_scanner import scan_sast
from backend.scanner.secrets_scanner import scan_secrets

SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "dist", "build", "__pycache__"}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _get_language(filename: str) -> str | None:
    """Return language identifier if file extension is supported, otherwise None."""
    lower_name = filename.lower()
    if lower_name == ".env":
        return "env"
    _, ext = os.path.splitext(lower_name)
    return EXTENSION_LANGUAGE_MAP.get(ext)


def scan_directory(root_dir: str) -> List[Dict[str, Any]]:
    """Walk root_dir safely as text and return all findings sorted by severity."""
    if not os.path.isdir(root_dir):
        raise ValueError(f"Target path does not exist or is not a directory: {root_dir}")

    start_time = time.monotonic()
    all_findings: List[Dict[str, Any]] = []

    for current_root, dirs, files in os.walk(root_dir):
        # Prune ignored directories in-place so os.walk never enters them
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for filename in sorted(files):
            if time.monotonic() - start_time > settings.SCAN_TIMEOUT_SEC:
                raise TimeoutError(
                    f"Scan exceeded the {settings.SCAN_TIMEOUT_SEC}-second limit."
                )

            language = _get_language(filename)
            if not language:
                continue

            full_path = os.path.join(current_root, filename)
            rel_path = os.path.relpath(full_path, root_dir).replace("\\", "/")

            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except OSError:
                continue

            lines = content.splitlines()
            all_findings.extend(scan_secrets(rel_path, lines, language))
            all_findings.extend(scan_sast(rel_path, lines, language))
            all_findings.extend(scan_quality(rel_path, lines, language))
            all_findings.extend(scan_dependencies(rel_path, content))

    all_findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 99),
            item["file_path"],
            item["line_no"],
        )
    )
    return all_findings
