"""All static analysis rules stored in one readable list for easy maintenance."""

from typing import Any, Dict, List

# Extension-to-language mapping used to filter applicable rules per file
EXTENSION_LANGUAGE_MAP: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".java": "java",
    ".php": "php",
    ".html": "html",
    ".json": "json",
    ".txt": "text",
    ".env": "env",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".xml": "xml",
    ".properties": "properties",
}

ALL_LANGUAGES = list(set(EXTENSION_LANGUAGE_MAP.values()))

# Each rule has: id, title, category, severity, languages, regex, description
# Optional: secret_group (1-based regex capture group containing the secret value to mask)
RULES: List[Dict[str, Any]] = [
    # --- Secrets (category: "Hard-coded secret") ---
    {
        "id": "SEC001",
        "title": "Hard-coded AWS Access Key",
        "category": "Hard-coded secret",
        "severity": "CRITICAL",
        "languages": ALL_LANGUAGES,
        "regex": r"(AKIA[0-9A-Z]{16})",
        "secret_group": 1,
        "description": "An AWS access key ID appears directly in source code.",
    },
    {
        "id": "SEC002",
        "title": "Hard-coded Password Assignment",
        "category": "Hard-coded secret",
        "severity": "HIGH",
        "languages": ALL_LANGUAGES,
        "regex": r"(?i)[a-z0-9_]*(?:password|passwd|pwd)\b\s*[:=]\s*[\"']([^\"'\s]{4,})[\"']",
        "secret_group": 1,
        "description": "A password literal is assigned directly in code or configuration.",
    },
    {
        "id": "SEC003",
        "title": "Hard-coded API Key or Secret Token",
        "category": "Hard-coded secret",
        "severity": "HIGH",
        "languages": ALL_LANGUAGES,
        "regex": r"(?i)[a-z0-9_]*(?:api_key|apikey|secret_key|auth_token|access_token|jwt_secret|secret)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-./+=]{12,})[\"']",
        "secret_group": 1,
        "description": "A long API key, secret, or token literal is embedded in source code.",
    },
    {
        "id": "SEC004",
        "title": "Private Key Block Exposed",
        "category": "Hard-coded secret",
        "severity": "CRITICAL",
        "languages": ALL_LANGUAGES,
        "regex": r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)",
        "secret_group": 1,
        "description": "A PEM-encoded private cryptographic key was found in the repository.",
    },
    {
        "id": "SEC005",
        "title": "Database URL with Embedded Credentials",
        "category": "Hard-coded secret",
        "severity": "HIGH",
        "languages": ALL_LANGUAGES,
        "regex": r"(?i)(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s/]+:([^@\s]+)@",
        "secret_group": 1,
        "description": "A database connection string includes an inline username and password.",
    },
    # --- Injection / insecure patterns (category: "Injection risk") ---
    {
        "id": "INJ001",
        "title": "Potential SQL Injection via String Formatting",
        "category": "Injection risk",
        "severity": "HIGH",
        "languages": ["python", "java", "javascript", "typescript"],
        "regex": r"(?:execute|executemany)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:\+|%|\.format\s*\())",
        "description": "SQL query appears to be built with string concatenation or formatting.",
    },
    {
        "id": "INJ002",
        "title": "OS Command Injection Risk",
        "category": "Injection risk",
        "severity": "HIGH",
        "languages": ["python"],
        "regex": r"(?:os\.system\s*\(|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True)",
        "description": "Running shell commands with os.system or shell=True risks command injection.",
    },
    {
        "id": "INJ003",
        "title": "Dangerous Dynamic Code Execution (eval/exec)",
        "category": "Injection risk",
        "severity": "HIGH",
        "languages": ["python"],
        "regex": r"(?<![a-zA-Z0-9_.])(?:eval|exec)\s*\(",
        "description": "eval() or exec() executes arbitrary code strings and is unsafe with untrusted input.",
    },
    {
        "id": "INJ004",
        "title": "Client-Side XSS / Unsafe DOM Execution",
        "category": "Injection risk",
        "severity": "MEDIUM",
        "languages": ["javascript", "typescript", "html"],
        "regex": r"(?<![a-zA-Z0-9_.])eval\s*\(|innerHTML\s*=|document\.write\s*\(",
        "description": "Using eval, innerHTML, or document.write can introduce Cross-Site Scripting (XSS).",
    },
    {
        "id": "INJ005",
        "title": "PHP SQL Injection with Superglobals",
        "category": "Injection risk",
        "severity": "HIGH",
        "languages": ["php"],
        "regex": r"(?:mysqli?_query)\s*\([^;]*\$_(?:GET|POST|REQUEST)",
        "description": "Direct use of $_GET or $_POST inside mysqli_query/mysql_query enables SQL injection.",
    },
    {
        "id": "INJ006",
        "title": "Unsafe Deserialization (pickle / yaml.load)",
        "category": "Injection risk",
        "severity": "HIGH",
        "languages": ["python"],
        "regex": r"pickle\.(?:loads|load)\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)",
        "description": "pickle.loads and yaml.load without SafeLoader can execute arbitrary code during parsing.",
    },
    # --- Weak validation / config (category: "Weak validation") ---
    {
        "id": "VAL001",
        "title": "TLS Certificate Verification Disabled",
        "category": "Weak validation",
        "severity": "MEDIUM",
        "languages": ["python", "javascript", "typescript"],
        "regex": r"verify\s*=\s*False",
        "description": "Disabling TLS verification exposes traffic to Man-in-the-Middle attacks.",
    },
    {
        "id": "VAL002",
        "title": "Debug Mode Enabled in Application",
        "category": "Weak validation",
        "severity": "MEDIUM",
        "languages": ["python"],
        "regex": r"(?:debug|DEBUG)\s*=\s*True",
        "description": "Debug mode exposes stack traces and interactive debuggers in production.",
    },
    {
        "id": "VAL003",
        "title": "Weak Cryptographic Hash (MD5 / SHA1)",
        "category": "Weak validation",
        "severity": "MEDIUM",
        "languages": ["python", "javascript", "typescript", "php", "java"],
        "regex": r"(?:hashlib\.(?:md5|sha1)|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']|\b(?:md5|sha1)\s*\()",
        "description": "MD5 and SHA1 are broken hash algorithms and unsuitable for passwords or integrity.",
    },
    {
        "id": "VAL004",
        "title": "Overly Permissive CORS Wildcard",
        "category": "Weak validation",
        "severity": "LOW",
        "languages": ["python", "javascript", "typescript", "php", "java"],
        "regex": r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']?\*",
        "description": "Allowing all origins (*) lets any external site make cross-origin requests.",
    },
    {
        "id": "VAL005",
        "title": "Bare Except or Empty Catch Block",
        "category": "Weak validation",
        "severity": "LOW",
        "languages": ["python", "javascript", "typescript", "java", "php"],
        "regex": r"^\s*except\s*:\s*$|catch\s*\([^)]*\)\s*\{\s*\}",
        "description": "Swallowing all exceptions hides bugs and security errors silently.",
    },
    # --- Quality (category: "Code quality") ---
    {
        "id": "QUAL001",
        "title": "Unresolved TODO / FIXME / HACK Comment",
        "category": "Code quality",
        "severity": "INFO",
        "languages": ALL_LANGUAGES,
        "regex": r"(?://|#|--|/\*)\s*(?:TODO|FIXME|HACK)\b",
        "description": "Pending developer markers may indicate unfinished logic or temporary workarounds.",
    },
    {
        "id": "QUAL002",
        "title": "Overly Long File or Function Block",
        "category": "Code quality",
        "severity": "INFO",
        "languages": ["python", "javascript", "typescript", "java", "php"],
        "regex": "",  # Checked structurally in quality_scanner.py
        "description": "Very large files (> 500 lines) or long functions (> 80 lines) reduce maintainability.",
    },
    {
        "id": "QUAL003",
        "title": "Debug Output Leftover (print / console.log)",
        "category": "Code quality",
        "severity": "INFO",
        "languages": ["python", "javascript", "typescript"],
        "regex": r"(?<![a-zA-Z0-9_.])(?:print|console\.log)\s*\(",
        "description": "Debug print statements should be replaced with structured logging.",
    },
]


def get_rules_by_category(category: str) -> List[Dict[str, Any]]:
    """Return all rules matching the given category name."""
    return [rule for rule in RULES if rule["category"] == category]
