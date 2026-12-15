"""JSON and standalone HTML security report generators."""

from typing import Any, Dict, List
from jinja2 import Template

from backend.models import Finding, Scan

HTML_REPORT_TEMPLATE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Security Audit Report - {{ project_name }}</title>
  <style>
    body { font-family: "Segoe UI", Arial, sans-serif; margin: 24px; color: #1e293b; background: #f8fafc; }
    .header { background: #0f172a; color: #ffffff; padding: 20px 24px; border-radius: 8px; }
    .header h1 { margin: 0 0 6px 0; font-size: 22px; }
    .meta { font-size: 13px; color: #cbd5e1; }
    .summary-grid { display: flex; gap: 16px; margin: 20px 0; flex-wrap: wrap; }
    .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; min-width: 140px; }
    .card-label { font-size: 12px; color: #64748b; text-transform: uppercase; }
    .card-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-weight: 700; font-size: 12px; color: #fff; }
    .gate-PASS { background: #16a34a; }
    .gate-WARNING { background: #ea580c; }
    .gate-BLOCK { background: #dc2626; }
    .sev-CRITICAL { background: #7f1d1d; }
    .sev-HIGH { background: #dc2626; }
    .sev-MEDIUM { background: #ea580c; }
    .sev-LOW { background: #ca8a04; }
    .sev-INFO { background: #64748b; }
    .box { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e2e8f0; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; font-size: 13px; }
    th { background: #f1f5f9; color: #0f172a; }
    pre { background: #0f172a; color: #e2e8f0; padding: 8px 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; margin: 6px 0; }
    .footer { text-align: center; color: #64748b; font-size: 12px; margin-top: 28px; }
  </style>
</head>
<body>
  <div class="header">
    <h1>DevSecOps Automated Code Audit Report</h1>
    <div class="meta">Project: <strong>{{ project_name }}</strong> | Scan #{{ scan.id }} | Date: {{ scan.created_at }}</div>
  </div>

  <div class="summary-grid">
    <div class="card">
      <div class="card-label">Security Gate</div>
      <div class="card-val"><span class="badge gate-{{ scan.gate_status }}">{{ scan.gate_status }}</span></div>
    </div>
    <div class="card">
      <div class="card-label">Security Score</div>
      <div class="card-val">{{ scan.score }} / 100</div>
    </div>
    <div class="card">
      <div class="card-label">Total Findings</div>
      <div class="card-val">{{ scan.total_findings }}</div>
    </div>
    <div class="card">
      <div class="card-label">Critical / High</div>
      <div class="card-val">{{ scan.critical }} / {{ scan.high }}</div>
    </div>
    <div class="card">
      <div class="card-label">Medium / Low / Info</div>
      <div class="card-val">{{ scan.medium }} / {{ scan.low }} / {{ scan.info }}</div>
    </div>
  </div>

  <div class="box">
    <strong>Executive Summary:</strong>
    <p>{{ scan.summary }}</p>
    <p><strong>Gate Reason:</strong> {{ scan.gate_reason }}</p>
  </div>

  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Rule &amp; Category</th>
        <th>Location &amp; Snippet</th>
        <th>Explanation &amp; Remediation</th>
      </tr>
    </thead>
    <tbody>
      {% for f in findings %}
      <tr>
        <td><span class="badge sev-{{ f.severity }}">{{ f.severity }}</span><br><small>{{ "AI" if f.ai_generated else "Rule-based" }}</small></td>
        <td><strong>{{ f.rule_id }}</strong>: {{ f.title }}<br><small>{{ f.category }}</small></td>
        <td><code>{{ f.file_path }}:{{ f.line_no }}</code><pre>{{ f.snippet }}</pre></td>
        <td>
          <strong>Why:</strong> {{ f.explanation }}<br>
          <strong>Fix:</strong> {{ f.fix_suggestion }}
          <pre>{{ f.secure_example }}</pre>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="4">No findings detected. Clean scan!</td></tr>
      {% endfor %}
    </tbody>
  </table>

  <div class="footer">Sanjivani K. B. P. Polytechnic, Kopargaon — Computer Engineering Final Year Project</div>
</body>
</html>
""")


def build_json_report(scan: Scan, findings: List[Finding]) -> Dict[str, Any]:
    """Build a structured JSON report dictionary from database records."""
    project_name = scan.project.name if scan.project else "Unknown"
    return {
        "scan_id": scan.id,
        "project_name": project_name,
        "source_type": scan.project.source_type if scan.project else "",
        "source_url": scan.project.source_url if scan.project else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else "",
        "duration_sec": scan.duration_sec,
        "score": scan.score,
        "gate_status": scan.gate_status,
        "gate_reason": scan.gate_reason,
        "summary": scan.summary,
        "counts": {
            "total": scan.total_findings,
            "CRITICAL": scan.critical,
            "HIGH": scan.high,
            "MEDIUM": scan.medium,
            "LOW": scan.low,
            "INFO": scan.info,
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "file_path": f.file_path,
                "line_no": f.line_no,
                "snippet": f.snippet,
                "explanation": f.explanation,
                "risk_priority": f.risk_priority,
                "fix_suggestion": f.fix_suggestion,
                "secure_example": f.secure_example,
                "ai_generated": f.ai_generated,
            }
            for f in findings
        ],
    }


def build_html_report(scan: Scan, findings: List[Finding]) -> str:
    """Render a standalone HTML report string using Jinja2."""
    project_name = scan.project.name if scan.project else "Unknown"
    return HTML_REPORT_TEMPLATE.render(
        project_name=project_name,
        scan=scan,
        findings=findings,
    )


def build_html_report_from_dicts(
    project_name: str,
    gate_result: Dict[str, Any],
    summary: str,
    findings: List[Dict[str, Any]],
) -> str:
    """Render a standalone HTML report directly from CLI scan dictionaries."""
    counts = gate_result["counts"]
    scan_stub = {
        "id": "CLI",
        "created_at": "Local CI Run",
        "gate_status": gate_result["status"],
        "gate_reason": gate_result["reason"],
        "score": gate_result["score"],
        "total_findings": len(findings),
        "critical": counts["CRITICAL"],
        "high": counts["HIGH"],
        "medium": counts["MEDIUM"],
        "low": counts["LOW"],
        "info": counts["INFO"],
        "summary": summary,
    }
    finding_stubs = [
        {**f, "secure_example": f.get("secure_code_example", "")}
        for f in findings
    ]
    return HTML_REPORT_TEMPLATE.render(
        project_name=project_name,
        scan=scan_stub,
        findings=finding_stubs,
    )
