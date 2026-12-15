"""Dependency scanner checking requirements.txt and package.json against vuln_db.json."""

import json
import os
import re
from typing import Any, Dict, List, Tuple

# Future enhancement: call the live OSV.dev API (https://api.osv.dev/v1/query)
# to check packages against an always-up-to-date vulnerability database.

VULN_DB_PATH = os.path.join(os.path.dirname(__file__), "vuln_db.json")


def _load_vuln_db() -> List[Dict[str, Any]]:
    """Load the local JSON list of known vulnerable package versions."""
    with open(VULN_DB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _parse_version(version_str: str) -> Tuple[int, ...]:
    """Convert a version string like '^3.2.1' or '==2.0.1' into a tuple of ints."""
    cleaned = version_str.strip().lstrip("^~>=<!v ")
    parts: List[int] = []
    for piece in cleaned.split("."):
        match = re.match(r"(\d+)", piece)
        if match:
            parts.append(int(match.group(1)))
        else:
            break
    return tuple(parts)


def _is_vulnerable(installed_ver: str, vulnerable_below: str) -> bool:
    """Return True if installed_ver is strictly lower than vulnerable_below."""
    v_inst = _parse_version(installed_ver)
    v_safe = _parse_version(vulnerable_below)
    if not v_inst or not v_safe:
        return False
    # Pad shorter tuple with zeros for fair comparison (e.g. 5.3 vs 5.4.0)
    max_len = max(len(v_inst), len(v_safe))
    v_inst = v_inst + (0,) * (max_len - len(v_inst))
    v_safe = v_safe + (0,) * (max_len - len(v_safe))
    return v_inst < v_safe


def _check_package(
    ecosystem: str,
    pkg_name: str,
    ver_str: str,
    file_path: str,
    line_no: int,
    snippet: str,
    vuln_db: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Match a single package and version against all entries in vuln_db."""
    matches: List[Dict[str, Any]] = []
    normalized = pkg_name.lower().strip()
    for entry in vuln_db:
        if entry["ecosystem"] == ecosystem and entry["package"].lower() == normalized:
            if _is_vulnerable(ver_str, entry["vulnerable_below"]):
                matches.append(
                    {
                        "rule_id": entry["cve"],
                        "title": f"Vulnerable {ecosystem} package: {pkg_name} ({entry['cve']})",
                        "category": "Vulnerable dependency",
                        "severity": entry["severity"],
                        "file_path": file_path,
                        "line_no": line_no,
                        "snippet": snippet[:200],
                        "language": ecosystem,
                        "vuln_summary": entry["summary"],
                        "fixed_version": entry["vulnerable_below"],
                    }
                )
    return matches


def _scan_requirements_txt(file_path: str, lines: List[str], vuln_db: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Parse pip requirements.txt lines and check pinned versions."""
    findings: List[Dict[str, Any]] = []
    req_pattern = re.compile(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=)\s*([0-9][0-9A-Za-z._-]*)")

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = req_pattern.match(line)
        if match:
            pkg_name, version = match.group(1), match.group(2)
            findings.extend(
                _check_package("pip", pkg_name, version, file_path, line_no, line, vuln_db)
            )
    return findings


def _scan_package_json(file_path: str, content: str, vuln_db: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Parse npm package.json dependencies and devDependencies."""
    findings: List[Dict[str, Any]] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    lines = content.splitlines()
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section, {})
        if not isinstance(deps, dict):
            continue
        for pkg_name, ver_str in deps.items():
            if not isinstance(ver_str, str):
                continue
            line_no = next(
                (i + 1 for i, l in enumerate(lines) if f'"{pkg_name}"' in l),
                1,
            )
            snippet = f'"{pkg_name}": "{ver_str}"'
            findings.extend(
                _check_package("npm", pkg_name, ver_str, file_path, line_no, snippet, vuln_db)
            )
    return findings


def scan_dependencies(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Scan dependency manifests (requirements.txt or package.json)."""
    filename = os.path.basename(file_path).lower()
    vuln_db = _load_vuln_db()

    if filename == "requirements.txt":
        return _scan_requirements_txt(file_path, content.splitlines(), vuln_db)
    if filename == "package.json":
        return _scan_package_json(file_path, content, vuln_db)
    return []
