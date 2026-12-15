# AI-Driven DevSecOps & Automated Code Auditing Platform

**Sanjivani K. B. P. Polytechnic, Kopargaon — Computer Engineering Final Year Capstone Project**

---

## 1. Problem Statement & Shift-Left Security

In traditional software workflows, security testing happens late—just before deployment—when fixing bugs is expensive and slow. **Shift-Left Security** moves code auditing earlier into the developer's workflow (coding, pull requests, and CI builds) so hard-coded secrets, injection flaws, and vulnerable dependencies are caught before they reach production.

### Objectives
1. **Automated Static Code Auditing (SAST):** Scan source files for hard-coded secrets, injection risks, weak configuration, and code quality issues.
2. **Dependency Vulnerability Checking:** Inspect `requirements.txt` and `package.json` against known CVEs in a local vulnerability database.
3. **AI-Assisted Remediation:** Explain vulnerabilities in plain English with short secure code examples using Google Gemini (with a built-in offline fallback).
4. **Configurable Security Gate:** Automatically evaluate builds as **PASS**, **WARNING**, or **BLOCK** with a 0–100 security score.
5. **Interactive Dashboard & Reports:** Track scan history, charts, and downloadable JSON/HTML audit reports.
6. **CI/CD Pipeline Integration:** Provide a CLI (`ci_scan.py`) and GitHub Actions workflow (`.github/workflows/devsecops.yml`) that stops risky builds automatically.

---

## 2. System Architecture

```mermaid
flowchart LR
    A[Developer] --> B[Git Repo / ZIP Upload]
    B --> C[Audit Engine: Secrets, SAST, Deps, Quality]
    C --> D[AI Analysis: Gemini + Offline Fallback]
    D --> E[Security Gate: PASS / WARNING / BLOCK]
    E --> F[HTML & JSON Reports + Dashboard]
```

---

## 3. Modules & Features Mapping

| Module | Files | Responsibility |
| --- | --- | --- |
| **1. Code Ingestion** | `backend/git_service.py` | Safe `.zip` extraction (20 MB max, zip-slip protection) & shallow `git clone --depth 1` |
| **2. Audit Engine** | `backend/scanner/*` | Walks allowed text extensions, runs Secrets, SAST, Dependency, and Quality scanners |
| **3. AI Explainer** | `backend/ai_service.py` | Explains top 15 findings via Gemini REST API (masked 1-line snippets only) + offline rule fallback |
| **4. Security Gate** | `backend/security_gate.py` | Enforces `CRITICAL`/`HIGH`/`MEDIUM` thresholds and computes 0–100 security score |
| **5. Persistence & API** | `backend/models.py`, `backend/main.py` | Stores projects, scans, and findings in SQLite (switchable via `DATABASE_URL`) & serves FastAPI endpoints |
| **6. Dashboard & CI/CD** | `frontend/*`, `backend/report_service.py`, `ci_scan.py` | Chart.js dashboard, expandable findings UI, JSON/HTML downloads, CLI + GitHub Actions |

---

## 4. Setup & Running Locally

### Windows (PowerShell)
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn backend.main:app --reload
```

### Linux / macOS (Bash)
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.main:app --reload
```

Open the application in your browser:
- **Dashboard:** http://localhost:8000
- **Interactive API Docs (Swagger):** http://localhost:8000/docs

### Optional: Free Gemini API Key
1. Visit [Google AI Studio](https://aistudio.google.com/apikey) and sign in with a Google account.
2. Click **Create API Key** (free tier available).
3. Paste the key into `.env` as `GEMINI_API_KEY=your_key_here`.

> **Note:** The platform works **100% offline without an API key**. When `GEMINI_API_KEY` is blank or unreachable, every finding automatically uses built-in rule-based explanations (`Rule-based` badge) instead of `AI` badges.

### Switching Database (SQLite → PostgreSQL / MySQL)
Edit one line in `.env`:
```env
DATABASE_URL=postgresql://user:password@localhost:5432/devsecops
```

---

## 5. Preparing the Demo ZIP & Pre-commit Hook

### Create `sample_vulnerable_app.zip` for UI Demo
- **Windows (PowerShell):**
  ```powershell
  Compress-Archive -Path .\sample_vulnerable_app\* -DestinationPath sample_vulnerable_app.zip -Force
  ```
- **Linux / macOS:**
  ```bash
  cd sample_vulnerable_app && zip -r ../sample_vulnerable_app.zip . && cd ..
  ```

### Optional Git Pre-Commit Hook (5 lines)
Save as `.git/hooks/pre-commit` (and `chmod +x .git/hooks/pre-commit`):
```sh
#!/bin/sh
echo "Running DevSecOps pre-commit security scan..."
python ci_scan.py --path .
```

---

## 6. Examiner Demo Script (Step-by-Step)

1. **Start the server:** Run `uvicorn backend.main:app --reload` and open `http://localhost:8000`.
2. **Upload vulnerable project:** Click **New Scan**, select `sample_vulnerable_app.zip`, and submit.
3. **Show Security Gate = BLOCK:** Point out the red `BLOCK` badge, low security score, and findings across all categories (hard-coded secrets masked as `AKI****`, SQL injection, `eval()`, `verify=False`, `md5`, vulnerable `Flask`/`Django`/`PyYAML` CVEs, and `TODO`).
4. **Inspect AI/Rule Remediation:** Click any finding row to show the masked snippet, plain-English explanation, and secure code fix.
5. **Download Reports:** Click **Download HTML Report** and **Download JSON** to show portable audit artifacts.
6. **Dashboard & History:** Open **Dashboard** (shows Chart.js severity doughnut, score trend, top categories) and **Scan History** (search & delete).
7. **Show CI/CD Blocking:** Run `python ci_scan.py --path sample_vulnerable_app` in the terminal—it prints the colored table, outputs `BLOCK`, generates `security-report.html`, and exits with code `1` (the same exit code that fails `.github/workflows/devsecops.yml`).

---

## 7. API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service health check |
| `POST` | `/api/scans/upload` | Upload `.zip` archive and run audit |
| `POST` | `/api/scans/repo` | Clone public `https://` Git repo and run audit |
| `GET` | `/api/scans` | List scans (optional `?project=` filter) |
| `GET` | `/api/scans/{id}` | Get scan summary and findings |
| `DELETE` | `/api/scans/{id}` | Delete a scan and its findings |
| `GET` | `/api/scans/{id}/findings` | Filter findings by `?severity=` and `?category=` |
| `GET` | `/api/scans/{id}/report.json` | Download JSON security report |
| `GET` | `/api/scans/{id}/report.html` | Download standalone HTML report |
| `GET` | `/api/stats` | Dashboard metrics and Chart.js datasets |

---

## 8. Detection Rules & Security Gate Policy

### Static Analysis Rules (`backend/scanner/rules.py`)

| Rule ID | Category | Severity | Title |
| --- | --- | --- | --- |
| `SEC001` | Hard-coded secret | CRITICAL | Hard-coded AWS Access Key (`AKIA...`) |
| `SEC002` | Hard-coded secret | HIGH | Hard-coded Password Assignment |
| `SEC003` | Hard-coded secret | HIGH | Hard-coded API Key or Secret Token |
| `SEC004` | Hard-coded secret | CRITICAL | Private Key Block Exposed |
| `SEC005` | Hard-coded secret | HIGH | Database URL with Embedded Credentials |
| `INJ001` | Injection risk | HIGH | Potential SQL Injection via String Formatting |
| `INJ002` | Injection risk | HIGH | OS Command Injection Risk (`os.system` / `shell=True`) |
| `INJ003` | Injection risk | HIGH | Dangerous Dynamic Code Execution (`eval`/`exec`) |
| `INJ004` | Injection risk | MEDIUM | Client-Side XSS / Unsafe DOM Execution |
| `INJ005` | Injection risk | HIGH | PHP SQL Injection with Superglobals |
| `INJ006` | Injection risk | HIGH | Unsafe Deserialization (`pickle` / `yaml.load`) |
| `VAL001` | Weak validation | MEDIUM | TLS Certificate Verification Disabled (`verify=False`) |
| `VAL002` | Weak validation | MEDIUM | Debug Mode Enabled (`debug=True`) |
| `VAL003` | Weak validation | MEDIUM | Weak Cryptographic Hash (`md5` / `sha1`) |
| `VAL004` | Weak validation | LOW | Overly Permissive CORS Wildcard (`*`) |
| `VAL005` | Weak validation | LOW | Bare `except:` or Empty `catch` Block |
| `QUAL001` | Code quality | INFO | Unresolved `TODO` / `FIXME` / `HACK` Comment |
| `QUAL002` | Code quality | INFO | Overly Long File (>500 lines) or Function (>80 lines) |
| `QUAL003` | Code quality | INFO | Debug Output Leftover (`print` / `console.log`) |

*(Plus 18 known CVEs in `backend/scanner/vuln_db.json` under category **Vulnerable dependency**.)*

### Security Gate Policy (`backend/security_gate.py`)

| Gate Status | Condition (defaults in `.env`) | CI/CD Exit Code |
| --- | --- | --- |
| **BLOCK** | `CRITICAL >= 1` OR `HIGH > MAX_HIGH` (default `3`) | `1` (Pipeline fails) |
| **WARNING** | `HIGH >= 1` OR `MEDIUM > MAX_MEDIUM` (default `5`) | `0` (`1` if `--strict`) |
| **PASS** | All counts within policy thresholds | `0` (Pipeline passes) |

**Security Score Formula:** `max(0, 100 - (critical * 25 + high * 10 + medium * 4 + low * 1))`

---

## 9. Limitations & Future Scope

### Current Limitations
- Regex-based SAST scans one line at a time without full AST/data-flow tracking, so it can produce false positives (e.g., inside comments or test strings).
- Dependency scanning uses a compact local `vuln_db.json` (18 entries) rather than a live advisory feed.

### Future Scope
1. **One-Click Auto-Fix with Approval:** Generate pull-request patches that developers review and approve before merging.
2. **Deeper Multi-Language AST Analysis:** Support Go, Rust, C#, and multi-line taint analysis.
3. **Container & IaC Scanning:** Audit `Dockerfile`, Kubernetes YAML, and Terraform configurations.
4. **Live OSV.dev Integration & Trend Analytics:** Query `https://api.osv.dev/v1/query` in real time and track team-wide remediation speed.
5. **Cloud Dashboard & Per-Project Policies:** Multi-user login and custom gate thresholds per repository.

---

## 10. Viva Q&A (10 Likely Questions)

1. **What is SAST?**
   Static Application Security Testing analyzes source code without executing it to find security bugs early.
2. **What does Shift-Left Security mean?**
   Moving security checks earlier ("to the left") in the software lifecycle—during coding and CI builds instead of after deployment.
3. **What is DevSecOps?**
   Integrating security practices and automated gates directly into DevOps CI/CD pipelines rather than treating security as a separate late stage.
4. **How does CI/CD use this platform?**
   GitHub Actions runs `python ci_scan.py --path .` on every push/PR; if the Security Gate returns `BLOCK`, the script exits with code `1` and stops the build.
5. **What is a False Positive?**
   When a scanner flags safe code as vulnerable (for example, a regex matching the word `password` inside documentation).
6. **What is a CVE?**
   Common Vulnerabilities and Exposures—a standardized public ID (like `CVE-2022-34265`) for known security flaws in software packages.
7. **How does the Security Gate decide PASS, WARNING, or BLOCK?**
   It checks severity counts against `.env` thresholds: any `CRITICAL` or `HIGH > 3` triggers `BLOCK`; `HIGH >= 1` or `MEDIUM > 5` triggers `WARNING`; otherwise `PASS`.
8. **Why use regex rules in a capstone SAST engine?**
   Regex rules are fast, transparent, easy to read and extend in `rules.py`, and require no heavy compiler toolchains.
9. **What are the limitations of regex-based scanning?**
   It lacks cross-file data-flow context, cannot trace variables across functions, and may flag benign strings matching risky patterns.
10. **How is AI used safely without leaking secrets or source code?**
    Only a single masked line snippet (secrets truncated to first 3 characters + `****`) and rule metadata are sent to Gemini, capped at the top 15 findings with an offline fallback.
