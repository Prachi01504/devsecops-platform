"""Simple pytest tests covering scanners, masking, gate policy, and scoring."""

from backend.scanner.dependency_scanner import scan_dependencies
from backend.scanner.quality_scanner import scan_quality
from backend.scanner.sast_scanner import scan_sast
from backend.scanner.secrets_scanner import scan_secrets
from backend.security_gate import calculate_security_score, count_severities, evaluate_security_gate


def test_secret_detected_and_masked():
    """Verify AWS keys are detected and masked to first 3 chars + ****."""
    raw_secret = "AKIAFAKEFAKEFAKE1234"
    lines = [f'AWS_KEY = "{raw_secret}"']
    findings = scan_secrets("app.py", lines, "python")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC001"
    assert raw_secret not in findings[0]["snippet"]
    assert "AKI****" in findings[0]["snippet"]


def test_sql_injection_detected():
    """Verify SQL string formatting inside execute() is flagged as INJ001."""
    lines = ['cursor.execute(f"SELECT * FROM users WHERE name = {user}")']
    findings = scan_sast("app.py", lines, "python")
    assert any(f["rule_id"] == "INJ001" for f in findings)


def test_vulnerable_dependency_detected():
    """Verify outdated packages in requirements.txt match vuln_db.json."""
    content = "Django==3.2.10\nrequests==2.31.0\n"
    findings = scan_dependencies("requirements.txt", content)
    assert len(findings) == 1
    assert findings[0]["category"] == "Vulnerable dependency"
    assert findings[0]["rule_id"] == "CVE-2022-34265"


def test_quality_scanner_detects_todo():
    """Verify TODO comments are flagged by the quality scanner."""
    lines = ["# TODO: replace temporary bypass"]
    findings = scan_quality("utils.py", lines, "python")
    assert any(f["rule_id"] == "QUAL001" for f in findings)


def test_security_gate_pass_warning_block():
    """Verify PASS, WARNING, and BLOCK rules against thresholds."""
    assert evaluate_security_gate([])["status"] == "PASS"
    assert evaluate_security_gate([{"severity": "HIGH"}])["status"] == "WARNING"
    assert evaluate_security_gate([{"severity": "CRITICAL"}])["status"] == "BLOCK"
    highs = [{"severity": "HIGH"}] * 4
    assert evaluate_security_gate(highs, max_high=3)["status"] == "BLOCK"


def test_security_score_calculation():
    """Verify score formula 100 - (25*C + 10*H + 4*M + 1*L) clamped at 0."""
    counts = count_severities([{"severity": "CRITICAL"}, {"severity": "HIGH"}, {"severity": "MEDIUM"}])
    assert calculate_security_score(counts) == 61
    extreme = count_severities([{"severity": "CRITICAL"}] * 5)
    assert calculate_security_score(extreme) == 0
