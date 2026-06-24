# API Security Testing Framework

A Python-based automated security testing framework for REST APIs, targeting **OWASP API Security Top 10** vulnerabilities. Built for penetration testers and Red Team professionals.

## What It Does

Scans API endpoints for authentication flaws, authorization bypasses, injection vulnerabilities, rate limiting gaps, and sensitive data exposure. Generates professional HTML/JSON security reports with evidence and remediation guidance.

## Modules

| Module | OWASP Category | What It Tests |
|--------|---------------|---------------|
| **auth_bypass** | API2 - Broken Authentication | JWT 'none' algorithm, signature bypass, token tampering, weak secrets, missing auth |
| **bola_idor** | API1 - Broken Object-Level Authorization | Sequential ID enumeration, IDOR, method tampering, parameter pollution |
| **fuzzer** | API8 - Security Misconfiguration | SQL injection, XSS, command injection, type confusion, boundary values |
| **rate_limit** | API4 - Unrestricted Resource Consumption | Missing rate limits, login brute-force, response degradation |
| **data_exposure** | API3/API9 - Data Exposure | Sensitive data in responses, verbose errors, debug endpoints, CORS, security headers |

## Quick Start

### 1. Install Dependencies

```bash
cd API-Security-Framework
pip install -r requirements.txt
```

### 2. Start the Vulnerable Test API

```bash
python vulnerable_api/app.py
```

This starts a deliberately vulnerable Flask API on `http://localhost:5000` with test credentials displayed on startup.

### 3. Run the Scanner

```bash
# Full scan with default config
python -m api_security_tester --target http://localhost:5000 --username john --password password123

# Run specific modules only
python -m api_security_tester --target http://localhost:5000 --token <JWT_TOKEN> --modules auth_bypass,bola_idor

# Use custom config
python -m api_security_tester --config config/my_config.yaml

# With OpenAPI spec for automatic endpoint discovery
python -m api_security_tester --target http://localhost:5000 --spec openapi.json --token <TOKEN>
```

### 4. Run the Demo (Automated)

```bash
python run_demo.py
```

This automatically starts the vulnerable API, runs all modules, and generates reports.

## CLI Options

```
--target, -t     Target base URL (e.g., http://localhost:5000)
--config, -c     Path to YAML config file (default: config/default_config.yaml)
--modules, -m    Comma-separated modules: auth_bypass,bola_idor,fuzzer,rate_limit,data_exposure
--spec, -s       Path to OpenAPI/Swagger spec file (.json)
--token          Pre-authenticated JWT/Bearer token
--username, -u   Username for authentication
--password, -p   Password for authentication
--output, -o     Output directory for reports (default: ./reports)
--verbose, -v    Enable verbose output
--no-report      Skip report generation
```

## Project Structure

```
API-Security-Framework/
├── api_security_tester/
│   ├── cli.py                  # CLI entry point
│   ├── __main__.py             # python -m support
│   ├── core/
│   │   ├── engine.py           # Test orchestration engine
│   │   ├── http_client.py      # HTTP client with auth and logging
│   │   ├── spec_parser.py      # OpenAPI/Swagger parser
│   │   └── reporter.py         # HTML/JSON report generator
│   ├── modules/
│   │   ├── auth_bypass.py      # JWT and authentication testing
│   │   ├── bola_idor.py        # IDOR and authorization testing
│   │   ├── fuzzer.py           # Input fuzzing (SQLi, XSS, etc.)
│   │   ├── rate_limit.py       # Rate limiting analysis
│   │   └── data_exposure.py    # Sensitive data detection
│   └── utils/
│       ├── jwt_utils.py        # JWT manipulation toolkit
│       ├── payloads.py         # Attack payload databases
│       └── logger.py           # Color-coded logging
├── vulnerable_api/
│   └── app.py                  # Deliberately vulnerable Flask API
├── config/
│   └── default_config.yaml     # Default scan configuration
├── reports/                    # Generated reports go here
├── run_demo.py                 # One-click demo script
└── requirements.txt
```

## Configuration

Edit `config/default_config.yaml` to customize scan behavior:

- **Target settings**: base URL, authentication type, credentials
- **Module settings**: enable/disable modules, adjust payload counts, ID ranges
- **Reporting**: output directory, formats (JSON/HTML), evidence inclusion
- **General**: timeouts, request delays, SSL verification

## Sample Output

The scanner produces findings like:

```
[CRITICAL] Weak JWT Secret: 'supersecret'
[CRITICAL] JWT 'none' Algorithm Bypass Accepted
[CRITICAL] IDOR: Sequential ID Enumeration on /api/users/{id}
[CRITICAL] Sensitive Data Exposure (password_field): /api/users
[HIGH]     Expired JWT Token Accepted
[HIGH]     No Rate Limit on Login: /api/auth/login
[HIGH]     CORS Reflects Arbitrary Origin: https://evil.com
[MEDIUM]   Reflected XSS: /api/echo
```

Reports are saved as interactive HTML (with expandable findings) and structured JSON.

## Vulnerable Test API

The included Flask API (`vulnerable_api/app.py`) contains intentional vulnerabilities for testing:

- Weak JWT secret ("supersecret") with 'none' algorithm accepted
- No authorization checks (any user can access any resource)
- SQL injection in search endpoint
- Passwords, SSNs, and API keys exposed in responses
- Debug and config endpoints with no authentication
- No rate limiting on any endpoint
- CORS wildcard reflecting any origin

**Test credentials**: `john` / `password123`

## Technologies

Python 3.8+, Flask, PyJWT, Requests, PyYAML, Jinja2, Colorama, SQLite

## Legal

This tool is for **authorized security testing only**. Only test APIs you own or have explicit written permission to test. Unauthorized testing is illegal.

## License

Educational project - use responsibly.
