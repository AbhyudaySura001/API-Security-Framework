# API Security Testing Framework — Setup Guide

A step-by-step guide to get this project up and running on your machine. No prior experience with security tools is needed — just follow along.

---

## What This Project Does

This is a Python-based tool that automatically scans REST APIs for security vulnerabilities. It tests for things like broken authentication, authorization bypasses, injection attacks, missing rate limits, and sensitive data exposure — all mapped to the OWASP API Security Top 10.

The project includes:

- A **scanner engine** with 5 testing modules
- A **built-in vulnerable API** you can practice against safely
- A **web dashboard** to view scan results visually
- Pre-built configs for **crAPI** and **vAPI** (popular vulnerable API labs)
- Professional **HTML and JSON reports** with evidence and remediation advice

---

## Prerequisites

Before starting, make sure you have these installed on your machine.

### 1. Python 3.8 or higher

Open a terminal (Command Prompt or PowerShell on Windows, Terminal on Linux/Mac) and run:

```
python --version
```

You should see something like `Python 3.10.x` or higher. If not, download Python from https://www.python.org/downloads/ and install it. **During installation on Windows, check the box that says "Add Python to PATH".**

### 2. pip (Python package manager)

pip usually comes with Python. Verify it:

```
pip --version
```

If it's missing, run: `python -m ensurepip --upgrade`

### 3. Git (optional but recommended)

If you want to track changes or push to GitHub:

```
git --version
```

Download from https://git-scm.com/downloads if needed.

---

## Step 1: Open the Project Folder

Navigate to the project directory in your terminal:

**Windows (Command Prompt):**
```
cd E:\Cysec\Cybersecurity Project Models\API-Security-Framework
```

**Windows (PowerShell):**
```
cd "E:\Cysec\Cybersecurity Project Models\API-Security-Framework"
```

**Linux / Mac:**
```
cd /path/to/API-Security-Framework
```

You should see files like `requirements.txt`, `run_demo.py`, and folders like `api_security_tester/`, `vulnerable_api/`, `dashboard/`.

To verify, run:

```
dir
```
(Windows) or `ls` (Linux/Mac).

---

## Step 2: Install Dependencies

Install all the Python packages the project needs:

```
pip install -r requirements.txt
```

This installs Flask, PyJWT, requests, PyYAML, colorama, and other libraries. It should take about 30 seconds.

If you get a permissions error, try:

```
pip install -r requirements.txt --user
```

---

## Step 3: Verify Everything Works — Run the Tests

Before doing anything else, run the test suite to make sure all components are healthy:

```
python -m pytest tests/ -v
```

You should see **372 tests passing** (all green). This confirms every module, parser, and utility is working correctly. If any test fails, double-check that you installed dependencies in Step 2.

A shorter check (just the count):

```
python -m pytest tests/ -q
```

---

## Step 4: Run Your First Scan (Quick Demo)

This is the easiest way to see the framework in action. The demo script does everything automatically — it starts a vulnerable test API, scans it, generates reports, and shuts down the API.

```
python run_demo.py
```

What happens behind the scenes:

1. Starts the built-in vulnerable Flask API on `http://localhost:5000`
2. Authenticates with test credentials (`john` / `password123`)
3. Runs all 5 scanning modules against the API
4. Generates reports in the `reports/` folder
5. Shuts down the vulnerable API

After it finishes, you'll see a summary of findings with severity levels (CRITICAL, HIGH, MEDIUM, LOW, INFO) printed in color in your terminal.

---

## Step 5: View the Generated Reports

After any scan, reports are saved in the `reports/` folder.

**JSON report** — machine-readable, contains all finding details, evidence, and metadata:
```
reports/scan_YYYYMMDD_HHMMSS.json
```

**HTML report** — human-readable, open it in your web browser:
```
reports/scan_YYYYMMDD_HHMMSS.html
```

To open the HTML report:

- **Windows:** Double-click the `.html` file, or run:
  ```
  start reports\scan_YYYYMMDD_HHMMSS.html
  ```
- **Linux:** `xdg-open reports/scan_*.html`
- **Mac:** `open reports/scan_*.html`

The HTML report shows each finding with its severity, description, affected endpoint, evidence (request/response), confidence score, and remediation steps.

---

## Step 6: Launch the Web Dashboard

The project includes a visual dashboard where you can browse all your scan results, filter findings, see OWASP coverage, and even launch new scans.

Start the dashboard server:

```
python dashboard/server.py
```

Then open your browser and go to:

```
http://localhost:5001
```

The dashboard has 5 tabs:

- **Dashboard** — Overview with severity stats, charts, risk scores
- **Reports** — Click any past scan to see its full details
- **Findings** — Filter by severity or module, expand to see evidence
- **OWASP Coverage** — Shows which OWASP API Top 10 categories your scans covered
- **Scans** — Launch a new scan directly from the browser

Press `Ctrl+C` in the terminal to stop the dashboard server when done.

---

## Step 7: Run the Scanner Manually (Custom Targets)

### Scan with the CLI

The framework has a full command-line interface. First, start the vulnerable API in one terminal:

```
python vulnerable_api/app.py
```

Then in a second terminal, run scans with different options:

**Full scan with username/password authentication:**
```
python -m api_security_tester --target http://localhost:5000 --username john --password password123
```

**Scan specific modules only:**
```
python -m api_security_tester --target http://localhost:5000 --username john --password password123 --modules auth_bypass,fuzzer
```

**Use a pre-obtained JWT token:**
```
python -m api_security_tester --target http://localhost:5000 --token YOUR_JWT_TOKEN_HERE
```

**Use a custom config file:**
```
python -m api_security_tester --config config/default_config.yaml
```

**Verbose output (shows every request):**
```
python -m api_security_tester --target http://localhost:5000 --username john --password password123 -v
```

### All CLI Options

| Flag | Short | Description |
|------|-------|-------------|
| `--target` | `-t` | Target API base URL |
| `--config` | `-c` | Path to YAML config file |
| `--modules` | `-m` | Comma-separated module list |
| `--spec` | `-s` | Path to OpenAPI/Swagger JSON spec |
| `--token` | | Pre-authenticated JWT/Bearer token |
| `--username` | `-u` | Username for login |
| `--password` | `-p` | Password for login |
| `--output` | `-o` | Output directory for reports |
| `--verbose` | `-v` | Show detailed request/response logs |
| `--no-report` | | Skip report generation |

---

## Step 8: Scan Real Vulnerable Labs (crAPI and vAPI)

Once you're comfortable with the basic scan, you can test against industry-standard vulnerable API labs. These require Docker.

### Setting Up Docker

See the detailed Docker installation guide: **`docs/DOCKER_SETUP.md`**

Quick summary:

1. Install Docker Desktop from https://www.docker.com/products/docker-desktop/
2. Make sure Docker is running (check for the Docker icon in your system tray)
3. Verify with: `docker --version`

### Scan crAPI (OWASP's Vulnerable API)

Start crAPI:
```
git clone https://github.com/OWASP/crAPI.git
cd crAPI/deploy/docker
docker compose up -d
```

Wait 60–90 seconds for all services to start, then run:

```
cd /path/to/API-Security-Framework
python run_crapi_scan.py
```

The script auto-registers a test user, authenticates, and scans 22 endpoints across OWASP categories.

Options:
```
python run_crapi_scan.py --base-url http://localhost:8888 --modules auth_bypass,bola_idor
python run_crapi_scan.py --skip-registration
```

### Scan vAPI

Start vAPI:
```
git clone https://github.com/roottusk/vapi.git
cd vapi
docker compose up -d
```

Run the scan:
```
cd /path/to/API-Security-Framework
python run_vapi_scan.py
```

Options:
```
python run_vapi_scan.py --api-range 1-5      # Test only API categories 1 through 5
python run_vapi_scan.py --modules fuzzer      # Run only the fuzzer module
```

---

## Project Structure — What's Where

```
API-Security-Framework/
│
├── api_security_tester/           # The main scanner package
│   ├── core/
│   │   ├── engine.py              # Orchestrates scan modules
│   │   ├── http_client.py         # Handles all HTTP requests
│   │   ├── reporter.py            # Generates HTML/JSON reports
│   │   ├── spec_parser.py         # Parses OpenAPI/Swagger specs
│   │   ├── endpoint_catalogue.py  # Manages endpoint inventory
│   │   └── request_builder.py     # Constructs test requests
│   ├── modules/
│   │   ├── auth_bypass.py         # Authentication testing
│   │   ├── bola_idor.py           # Authorization/IDOR testing
│   │   ├── fuzzer.py              # Injection fuzzing (SQLi, XSS)
│   │   ├── rate_limit.py          # Rate limit detection
│   │   └── data_exposure.py       # Sensitive data detection
│   ├── utils/
│   │   ├── confidence.py          # Confidence scoring & FP filtering
│   │   ├── jwt_utils.py           # JWT token manipulation
│   │   ├── payloads.py            # Attack payload databases
│   │   ├── response_analyzer.py   # Response pattern analysis
│   │   └── logger.py              # Color-coded logging
│   └── cli.py                     # Command-line interface
│
├── vulnerable_api/
│   └── app.py                     # Built-in vulnerable API for testing
│
├── dashboard/
│   ├── server.py                  # Flask backend (port 5001)
│   └── static/
│       └── index.html             # Web dashboard frontend
│
├── config/
│   ├── default_config.yaml        # Default scan settings
│   ├── crapi_config.yaml          # Config for crAPI scanning
│   └── vapi_config.yaml           # Config for vAPI scanning
│
├── tests/                         # 372 unit tests
├── reports/                       # Generated scan reports
├── docs/
│   ├── SETUP_GUIDE.md             # This file
│   └── DOCKER_SETUP.md            # Docker installation guide
│
├── run_demo.py                    # One-click demo scan
├── run_crapi_scan.py              # crAPI automated scanner
├── run_vapi_scan.py               # vAPI automated scanner
├── requirements.txt               # Python dependencies
└── README.md                      # Project overview
```

---

## Understanding Scan Output

### Severity Levels

Each finding has a severity level:

- **CRITICAL** — Immediate exploit risk (e.g., JWT 'none' algorithm bypass, SQL injection)
- **HIGH** — Significant vulnerability (e.g., expired tokens accepted, no rate limit on login)
- **MEDIUM** — Moderate risk (e.g., reflected XSS, weak CORS policy)
- **LOW** — Minor issue (e.g., missing security headers)
- **INFO** — Informational (e.g., server version disclosed)

### Confidence Scores

Every finding also gets a confidence score from 0 to 100:

- **HIGH (90–100)** — Strong evidence, very likely a real vulnerability
- **MEDIUM (70–89)** — Good evidence, probable vulnerability
- **LOW (40–69)** — Some evidence, needs manual verification
- **TENTATIVE (0–39)** — Weak evidence, may be a false positive

The framework automatically filters out likely false positives and downgrades low-confidence findings to lower severity levels.

### OWASP API Top 10 Mapping

Each finding maps to one of the OWASP API Security Top 10 categories:

| ID | Category |
|----|----------|
| API1 | Broken Object-Level Authorization |
| API2 | Broken Authentication |
| API3 | Broken Object Property-Level Authorization |
| API4 | Unrestricted Resource Consumption |
| API5 | Broken Function-Level Authorization |
| API6 | Unrestricted Access to Sensitive Business Flows |
| API7 | Server-Side Request Forgery |
| API8 | Security Misconfiguration |
| API9 | Improper Inventory Management |
| API10 | Unsafe Consumption of APIs |

---

## Common Issues and Fixes

**"ModuleNotFoundError: No module named 'api_security_tester'"**
Make sure you're running commands from the `API-Security-Framework/` root directory, not from inside a subfolder.

**"Address already in use" when starting the vulnerable API**
Another process is using port 5000. Kill it or use a different port:
```
python vulnerable_api/app.py  # uses 5000 by default
```
On Windows, find and kill the process:
```
netstat -ano | findstr :5000
taskkill /PID <PID_NUMBER> /F
```

**"Connection refused" when scanning**
The target API isn't running. Start it first (Step 4 or Step 7), wait a few seconds, then scan.

**Dashboard shows no reports**
Run a scan first (Step 4). The dashboard reads from the `reports/` folder — if there are no `.json` files there, it has nothing to display.

**Tests fail after a fresh clone**
Run `pip install -r requirements.txt` again. If tests still fail, clear any stale cache:
```
find . -name "__pycache__" -exec rm -rf {} + 2>/dev/null
python -m pytest tests/ -v
```
(On Windows, delete `__pycache__` folders manually or use: `for /r %d in (__pycache__) do @if exist "%d" rd /s /q "%d"`)

---

## Quick Reference — Commands Cheat Sheet

| What You Want to Do | Command |
|---------------------|---------|
| Install dependencies | `pip install -r requirements.txt` |
| Run all tests | `python -m pytest tests/ -v` |
| Run demo scan (automatic) | `python run_demo.py` |
| Start vulnerable API manually | `python vulnerable_api/app.py` |
| Scan with CLI | `python -m api_security_tester -t http://localhost:5000 -u john -p password123` |
| Scan specific modules | `python -m api_security_tester -t http://localhost:5000 -u john -p password123 -m auth_bypass,fuzzer` |
| Launch web dashboard | `python dashboard/server.py` |
| Scan crAPI | `python run_crapi_scan.py` |
| Scan vAPI | `python run_vapi_scan.py` |

---

## Next Steps

Once you've run your first scan successfully:

1. **Explore the HTML report** — Open it in a browser and click through each finding
2. **Try the dashboard** — Launch it and browse your results visually
3. **Modify the config** — Edit `config/default_config.yaml` to enable/disable modules or tweak settings
4. **Set up Docker labs** — Follow `docs/DOCKER_SETUP.md` to run crAPI and vAPI for real-world practice
5. **Read the code** — Start with `api_security_tester/core/engine.py` to understand how modules are orchestrated
6. **Add to GitHub** — Push the project to your portfolio with a good README (already included)

Happy hacking — legally and ethically!
