"""AI vulnerability explainer and scan summarizer with built-in offline fallback."""

import json
from typing import Any, Dict, List
import requests

from backend.config import settings

# Built-in explanations and fixes for every rule ID so demos always work offline
FALLBACK_EXPLANATIONS: Dict[str, Dict[str, str]] = {
    "SEC001": {
        "explanation": "An AWS access key ID is hard-coded in the file. Anyone who reads the repository can steal it and access your cloud account.",
        "risk_priority": "Immediate — revoke the exposed key and move credentials out of code.",
        "fix_suggestion": "Remove the key from source code, rotate it in AWS IAM, and read it from an environment variable.",
        "secure_code_example": 'import os\nAWS_ACCESS_KEY = os.getenv("AWS_ACCESS_KEY_ID")',
    },
    "SEC002": {
        "explanation": "A password is written directly in the code. Storing plain-text passwords in source control exposes databases and admin accounts.",
        "risk_priority": "High — replace with environment variables or a secrets manager.",
        "fix_suggestion": "Load the password from an environment variable using os.getenv() or a .env file excluded by .gitignore.",
        "secure_code_example": 'import os\nDB_PASSWORD = os.getenv("DB_PASSWORD", "")',
    },
    "SEC003": {
        "explanation": "An API key or secret token is embedded in code. Attackers scan public repositories to hijack APIs and steal data.",
        "risk_priority": "High — rotate the token and store it in environment configuration.",
        "fix_suggestion": "Move the API token into a .env file or CI/CD secret store and load it at runtime.",
        "secure_code_example": 'import os\nAPI_KEY = os.environ["API_KEY"]',
    },
    "SEC004": {
        "explanation": "A private cryptographic key block was committed to code. Private keys prove identity and allow decryption or impersonation if leaked.",
        "risk_priority": "Immediate — revoke/reissue the certificate and remove the key from Git history.",
        "fix_suggestion": "Store private keys outside the codebase on secure server storage and reference the file path via config.",
        "secure_code_example": 'import os\nKEY_PATH = os.getenv("TLS_PRIVATE_KEY_PATH")',
    },
    "SEC005": {
        "explanation": "A database connection string includes an inline username and password. Anyone reading config files gets full database access.",
        "risk_priority": "High — externalize connection credentials immediately.",
        "fix_suggestion": "Read the complete DATABASE_URL from an environment variable instead of hard-coding credentials.",
        "secure_code_example": 'import os\nDATABASE_URL = os.getenv("DATABASE_URL")',
    },
    "INJ001": {
        "explanation": "The SQL query is constructed using string formatting or concatenation. Attackers can inject SQL syntax to read or delete records.",
        "risk_priority": "High — fix before deployment to prevent data breaches.",
        "fix_suggestion": "Use parameterized queries (placeholders like ? or %s) so the database treats input strictly as data.",
        "secure_code_example": 'cursor.execute("SELECT id, username FROM users WHERE username = ?", (username,))',
    },
    "INJ002": {
        "explanation": "Running shell commands via os.system or shell=True passes input through the OS shell, enabling command injection.",
        "risk_priority": "High — untrusted input can execute arbitrary OS commands.",
        "fix_suggestion": "Use subprocess.run() with an argument list and shell=False (the default).",
        "secure_code_example": 'import subprocess\nsubprocess.run(["ls", "-la", folder_path], check=True)',
    },
    "INJ003": {
        "explanation": "eval() and exec() run arbitrary Python code from strings. If user input reaches them, attackers gain full server control.",
        "risk_priority": "High — replace dynamic evaluation with safe parsing.",
        "fix_suggestion": "Use ast.literal_eval() for literals, json.loads() for JSON, or explicit allowed operations.",
        "secure_code_example": 'import ast\ndata = ast.literal_eval(user_input)',
    },
    "INJ004": {
        "explanation": "Using eval(), innerHTML, or document.write with untrusted data allows attackers to run malicious JavaScript in users' browsers (XSS).",
        "risk_priority": "Medium-High — sanitize or use safe DOM text APIs.",
        "fix_suggestion": "Use textContent instead of innerHTML and avoid eval() or document.write().",
        "secure_code_example": 'const el = document.getElementById("greeting");\nel.textContent = "Hello " + name;',
    },
    "INJ005": {
        "explanation": "PHP superglobals ($_GET/$_POST) are concatenated straight into a SQL query, allowing attackers to manipulate the query.",
        "risk_priority": "High — use prepared statements immediately.",
        "fix_suggestion": "Switch to mysqli prepared statements with bind_param() or PDO placeholders.",
        "secure_code_example": '$stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");\n$stmt->bind_param("i", $_GET["id"]);',
    },
    "INJ006": {
        "explanation": "pickle.loads and yaml.load (without SafeLoader) can instantiate arbitrary objects and execute malicious code during parsing.",
        "risk_priority": "High — never deserialize untrusted data with pickle or unsafe YAML.",
        "fix_suggestion": "Use json.loads() for data exchange or yaml.safe_load() for YAML files.",
        "secure_code_example": "import yaml\nconfig = yaml.safe_load(raw_yaml)",
    },
    "VAL001": {
        "explanation": "Setting verify=False disables SSL/TLS certificate validation, allowing attackers on the network to intercept traffic.",
        "risk_priority": "Medium — enable certificate verification in all HTTP calls.",
        "fix_suggestion": "Remove verify=False or pass a trusted CA certificate bundle path.",
        "secure_code_example": "response = requests.get(url, timeout=5)",
    },
    "VAL002": {
        "explanation": "Running Flask or Django with debug=True exposes an interactive traceback and source code details if an error occurs.",
        "risk_priority": "Medium — disable debug mode in production builds.",
        "fix_suggestion": "Read debug mode from an environment variable defaulting to False.",
        "secure_code_example": 'import os\napp.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")',
    },
    "VAL003": {
        "explanation": "MD5 and SHA-1 are cryptographically broken and fast to brute-force, making them unsafe for passwords.",
        "risk_priority": "Medium — migrate password hashing to a modern slow hash.",
        "fix_suggestion": "Use bcrypt, argon2, or hashlib.pbkdf2_hmac with a per-user random salt.",
        "secure_code_example": 'import hashlib, os\nsalt = os.urandom(16)\nhash_val = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)',
    },
    "VAL004": {
        "explanation": "A wildcard CORS policy (*) permits any website to send cross-origin requests to your backend API.",
        "risk_priority": "Low-Medium — restrict CORS to trusted frontend origins.",
        "fix_suggestion": "Explicitly list only the domain(s) your frontend is hosted on.",
        "secure_code_example": 'allow_origins=["https://app.example.com"]',
    },
    "VAL005": {
        "explanation": "A bare except or empty catch block hides unexpected errors and makes security failures silent.",
        "risk_priority": "Low — catch specific exceptions and log them.",
        "fix_suggestion": "Catch the exact exception type you expect and log or handle it cleanly.",
        "secure_code_example": "except ValueError as exc:\n    logger.warning('Invalid input: %s', exc)",
    },
    "QUAL001": {
        "explanation": "TODO, FIXME, or HACK comments often mark incomplete security checks or temporary shortcuts.",
        "risk_priority": "Informational — review before final release.",
        "fix_suggestion": "Resolve the pending task or track it in an issue tracker and remove the inline hack.",
        "secure_code_example": "# Tracked in issue #42 and resolved with proper validation.",
    },
    "QUAL002": {
        "explanation": "Very large files or functions are harder to audit, test, and maintain safely.",
        "risk_priority": "Informational — refactor into smaller focused modules.",
        "fix_suggestion": "Split large files or long functions into smaller single-purpose functions.",
        "secure_code_example": "def validate_input(data): ...\ndef process_request(data): ...",
    },
    "QUAL003": {
        "explanation": "Debug print() or console.log() statements clutter logs and can accidentally leak sensitive variables.",
        "risk_priority": "Informational — remove debug prints before merging.",
        "fix_suggestion": "Replace print/console.log with a proper logger that masks sensitive data.",
        "secure_code_example": 'import logging\nlogging.info("User login processed")',
    },
}


def _dependency_fallback(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Build a clear rule-based fallback for vulnerable dependency findings."""
    summary = finding.get("vuln_summary") or "Known vulnerability in this dependency version."
    fixed_ver = finding.get("fixed_version") or "the latest patched version"
    snippet = finding.get("snippet", "")
    return {
        "explanation": f"{summary} Using an outdated package version leaves the application exposed to known public exploits.",
        "risk_priority": f"{finding.get('severity', 'HIGH')} — upgrade this dependency promptly.",
        "fix_suggestion": f"Update the package in your manifest to version {fixed_ver} or newer and re-run the scan.",
        "secure_code_example": f"# Upgrade {snippet} -> >= {fixed_ver}",
        "ai_generated": False,
    }


def _get_fallback(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Return rule-based fallback explanation and fix for any finding."""
    rule_id = finding.get("rule_id", "")
    if rule_id.startswith("CVE-") or finding.get("category") == "Vulnerable dependency":
        return _dependency_fallback(finding)

    entry = FALLBACK_EXPLANATIONS.get(
        rule_id,
        {
            "explanation": finding.get("title", "Potential security or quality issue detected."),
            "risk_priority": f"{finding.get('severity', 'MEDIUM')} — review this line carefully.",
            "fix_suggestion": "Follow secure coding practices and avoid untrusted input or hard-coded secrets.",
            "secure_code_example": "# Review and replace with a parameterized or configured approach",
        },
    )
    return {**entry, "ai_generated": False}


def _call_gemini(finding: Dict[str, Any]) -> Dict[str, Any] | None:
    """Call Gemini REST API with only masked one-line snippet; return None on any error."""
    if not settings.GEMINI_API_KEY:
        return None

    prompt = (
        "You are a DevSecOps mentor explaining a code security finding to a diploma computer engineering student.\n"
        f"Rule Title: {finding.get('title')}\n"
        f"Severity: {finding.get('severity')}\n"
        f"Language: {finding.get('language', 'unknown')}\n"
        f"Code Snippet (1 line, secrets masked): {finding.get('snippet')}\n\n"
        "Return STRICT JSON with exactly 4 string keys:\n"
        '- "explanation": 2 plain-English sentences explaining why this is risky.\n'
        '- "risk_priority": short urgency phrase.\n'
        '- "fix_suggestion": concise actionable fix in plain English.\n'
        '- "secure_code_example": short corrected code snippet (max 6 lines).\n'
    )

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.GEMINI_MODEL}:generateContent?key={settings.GEMINI_API_KEY}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.2,
        },
    }

    try:
        response = requests.post(url, json=payload, timeout=settings.AI_TIMEOUT_SEC)
        response.raise_for_status()
        data = response.json()
        raw_text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        # Clean optional markdown fences if the model wrapped JSON
        if raw_text.startswith("```"):
            raw_text = raw_text.strip("`").removeprefix("json").strip()
        parsed = json.loads(raw_text)
        required_keys = ("explanation", "risk_priority", "fix_suggestion", "secure_code_example")
        if all(isinstance(parsed.get(k), str) and parsed[k].strip() for k in required_keys):
            return {
                "explanation": parsed["explanation"].strip(),
                "risk_priority": parsed["risk_priority"].strip(),
                "fix_suggestion": parsed["fix_suggestion"].strip(),
                "secure_code_example": parsed["secure_code_example"].strip(),
                "ai_generated": True,
            }
    except Exception:
        return None
    return None


def explain_finding(finding: Dict[str, Any], allow_ai: bool = True) -> Dict[str, Any]:
    """Return AI explanation for a finding, falling back safely to built-in rules."""
    if allow_ai and settings.GEMINI_API_KEY:
        ai_result = _call_gemini(finding)
        if ai_result is not None:
            return ai_result
    return _get_fallback(finding)


def enrich_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Enrich top N findings with AI (when configured) and rest with rule-based fallback."""
    enriched: List[Dict[str, Any]] = []
    for index, finding in enumerate(findings):
        use_ai = index < settings.AI_TOP_N_FINDINGS
        details = explain_finding(finding, allow_ai=use_ai)
        enriched.append({**finding, **details})
    return enriched


def summarize_scan(findings: List[Dict[str, Any]], gate_result: Dict[str, Any]) -> str:
    """Generate a 3-4 line executive summary using Gemini or a clear offline fallback."""
    counts = gate_result["counts"]
    fallback_summary = (
        f"Security Gate Status: {gate_result['status']} (Score: {gate_result['score']}/100). "
        f"The audit discovered {len(findings)} total findings: {counts['CRITICAL']} Critical, "
        f"{counts['HIGH']} High, {counts['MEDIUM']} Medium, {counts['LOW']} Low, and {counts['INFO']} Info. "
        f"Gate Decision: {gate_result['reason']}"
    )

    if not settings.GEMINI_API_KEY or not findings:
        return fallback_summary

    top_titles = ", ".join(f"{f['severity']}: {f['title']}" for f in findings[:6])
    prompt = (
        "Write a 3-4 line plain-English executive security summary for a student DevSecOps dashboard.\n"
        f"Gate Status: {gate_result['status']}, Score: {gate_result['score']}/100.\n"
        f"Counts: {counts}. Top issues: {top_titles}.\n"
        "Be clear, constructive, and concise (plain text only, no markdown bullets)."
    )
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.GEMINI_MODEL}:generateContent?key={settings.GEMINI_API_KEY}"
    )
    try:
        resp = requests.post(
            url,
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=settings.AI_TIMEOUT_SEC,
        )
        resp.raise_for_status()
        text = resp.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
        if text:
            return text
    except Exception:
        pass
    return fallback_summary
