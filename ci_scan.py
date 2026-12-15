"""CLI security scanner for local checks and CI/CD pipelines."""

import argparse
import io
import os
import sys
import zipfile
from typing import Any, Dict, List

import requests

from backend.ai_service import enrich_findings, summarize_scan
from backend.report_service import build_html_report_from_dicts
from backend.scanner.engine import SKIP_DIRS, scan_directory
from backend.security_gate import evaluate_security_gate

# Enable ANSI colors on Windows terminals when colorama is installed
try:
    import colorama

    colorama.init()
except ImportError:
    pass

COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[96m",
    "INFO": "\033[90m",
    "PASS": "\033[92m",
    "WARNING": "\033[93m",
    "BLOCK": "\033[91m",
    "RESET": "\033[0m",
}


def _colorize(text: str, key: str) -> str:
    """Wrap text in ANSI color codes for readable terminal output."""
    return f"{COLORS.get(key, '')}{text}{COLORS['RESET']}"


def _zip_directory(target_path: str) -> bytes:
    """Pack a directory into an in-memory ZIP archive, skipping build/vendor folders."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for filename in files:
                full = os.path.join(root, filename)
                rel = os.path.relpath(full, target_path)
                zf.write(full, rel)
    return buffer.getvalue()


def _print_findings_table(findings: List[Dict[str, Any]]) -> None:
    """Print a compact colored table of findings to stdout."""
    if not findings:
        print("No security or quality findings detected.")
        return

    print(f"\n{'SEVERITY':<10} {'RULE':<14} {'LOCATION':<35} {'TITLE'}")
    print("-" * 90)
    for f in findings:
        sev = f["severity"]
        loc = f"{f['file_path']}:{f['line_no']}"
        print(f"{_colorize(f'{sev:<10}', sev)} {f['rule_id']:<14} {loc:<35} {f['title']}")


def _run_remote(api_url: str, target_path: str) -> tuple[str, int, str, List[Dict[str, Any]], str]:
    """Upload zipped target_path to a running platform API and return gate + HTML report."""
    project_name = os.path.basename(os.path.abspath(target_path)) or "ci-project"
    zip_bytes = _zip_directory(target_path)
    base_url = api_url.rstrip("/")

    resp = requests.post(
        f"{base_url}/api/scans/upload",
        files={"file": (f"{project_name}.zip", zip_bytes, "application/zip")},
        data={"project_name": project_name},
        timeout=65,
    )
    resp.raise_for_status()
    scan = resp.json()

    html_resp = requests.get(f"{base_url}/api/scans/{scan['id']}/report.html", timeout=15)
    html_text = html_resp.text if html_resp.ok else ""
    return (
        scan["gate_status"],
        scan["score"],
        scan["gate_reason"],
        scan.get("findings", []),
        html_text,
    )


def _run_local(target_path: str) -> tuple[str, int, str, List[Dict[str, Any]], str]:
    """Run the audit engine locally without needing the web server."""
    project_name = os.path.basename(os.path.abspath(target_path)) or "ci-project"
    raw_findings = scan_directory(target_path)
    gate = evaluate_security_gate(raw_findings)
    enriched = enrich_findings(raw_findings)
    summary = summarize_scan(enriched, gate)
    html_text = build_html_report_from_dicts(project_name, gate, summary, enriched)
    return gate["status"], gate["score"], gate["reason"], enriched, html_text


def main() -> int:
    """Parse CLI arguments, execute scan, write HTML report, and set exit code."""
    parser = argparse.ArgumentParser(description="DevSecOps CI/CD Code Audit CLI")
    parser.add_argument("--path", default=".", help="Directory path to scan")
    parser.add_argument("--api", default=None, help="Optional API base URL (e.g. http://localhost:8000)")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 on WARNING as well as BLOCK")
    parser.add_argument("--report", default="security-report.html", help="Output HTML report path")
    args = parser.parse_args()

    if not os.path.isdir(args.path):
        print(f"Error: Path does not exist: {args.path}", file=sys.stderr)
        return 1

    if args.api:
        gate_status, score, reason, findings, html_text = _run_remote(args.api, args.path)
    else:
        gate_status, score, reason, findings, html_text = _run_local(args.path)

    if html_text:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(html_text)

    _print_findings_table(findings)
    print(f"\nSecurity Score : {score}/100")
    print(f"Security Gate  : {_colorize(gate_status, gate_status)} — {reason}")
    print(f"HTML Report    : {args.report}")

    if gate_status == "BLOCK":
        return 1
    if gate_status == "WARNING" and args.strict:
        return 1
    if gate_status == "WARNING":
        print(_colorize("WARNING: Security warnings found (build allowed without --strict).", "WARNING"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
