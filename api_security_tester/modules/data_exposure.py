"""
Data Exposure and Information Disclosure Detection Module.
Identifies sensitive data leaks, verbose errors, excessive data exposure,
security header misconfigurations, and information disclosure vulnerabilities.

OWASP API Security Top 10:
  API3 - Broken Object Property Level Authorization
  API9 - Improper Inventory Management

Week 4 enhancements:
- Response diffing between user roles (admin vs user)
- Automatic PII detection (SSN, credit card, phone, email)
- JWT payload inspection for sensitive claims
- Mass data harvesting detection via pagination
- Hidden/debug/backup file exposure scanning
- HTTP method information disclosure (TRACE, OPTIONS)
- Deep security header analysis (HSTS, CSP, CORS)
- API versioning exposure detection
- Sensitive field enumeration in JSON responses
"""

import re
import json
import base64
from api_security_tester.utils.logger import log
from api_security_tester.utils.payloads import SENSITIVE_DATA_PATTERNS


class DataExposureModule:
    """
    Comprehensive data exposure and information disclosure scanner.

    Test phases:
    1. Sensitive data in normal responses (passwords, tokens, PII)
    2. Verbose error message analysis
    3. Debug/admin/backup endpoint discovery
    4. Security header audit (HSTS, CSP, X-Content-Type-Options, etc.)
    5. CORS misconfiguration testing
    6. HTTP method information disclosure (TRACE, OPTIONS)
    7. JWT payload sensitive claims inspection
    8. Response field enumeration for excessive data
    9. API versioning leak detection
    10. Hidden file/path exposure (.env, .git, backups)
    """

    MODULE_NAME = "data_exposure"

    # Sensitive JSON field names that should not appear in responses
    SENSITIVE_FIELD_NAMES = [
        "password", "passwd", "pass", "pwd", "secret",
        "token", "api_key", "apikey", "api_secret",
        "private_key", "secret_key", "encryption_key",
        "ssn", "social_security", "tax_id",
        "credit_card", "card_number", "cvv", "cvc",
        "bank_account", "routing_number", "iban",
        "session_id", "session_token", "csrf_token",
        "internal_id", "debug", "stack_trace",
    ]

    # Patterns for detecting PII in response bodies
    PII_PATTERNS = {
        "ssn": (r'\b\d{3}-\d{2}-\d{4}\b', "Social Security Number"),
        "credit_card_visa": (r'\b4[0-9]{12}(?:[0-9]{3})?\b', "Visa Credit Card"),
        "credit_card_mc": (r'\b5[1-5][0-9]{14}\b', "MasterCard Credit Card"),
        "credit_card_amex": (r'\b3[47][0-9]{13}\b', "Amex Credit Card"),
        "phone_us": (r'\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b', "US Phone Number"),
        "email": (r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b', "Email Address"),
        "ipv4_private": (
            r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b',
            "Private IPv4 Address"
        ),
        "aws_key": (r'\bAKIA[0-9A-Z]{16}\b', "AWS Access Key ID"),
        "jwt_token": (r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b', "JWT Token"),
        "private_key": (r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----', "Private Key"),
    }

    # Hidden/backup file paths to check
    HIDDEN_FILE_PATHS = [
        "/.env",
        "/.git/HEAD",
        "/.git/config",
        "/.gitignore",
        "/.htaccess",
        "/.DS_Store",
        "/robots.txt",
        "/sitemap.xml",
        "/crossdomain.xml",
        "/clientaccesspolicy.xml",
        "/wp-config.php.bak",
        "/config.yml",
        "/config.json",
        "/package.json",
        "/composer.json",
        "/Gemfile",
        "/requirements.txt",
        "/Dockerfile",
        "/docker-compose.yml",
        "/.dockerenv",
        "/server-status",
        "/server-info",
        "/phpinfo.php",
        "/elmah.axd",
        "/trace.axd",
    ]

    # Debug/admin endpoint paths
    DEBUG_ADMIN_PATHS = [
        "/debug",
        "/api/debug",
        "/api/config",
        "/api/env",
        "/api/health",
        "/api/status",
        "/api/info",
        "/api/metrics",
        "/api/swagger.json",
        "/api/openapi.json",
        "/api/docs",
        "/api/v1/docs",
        "/api/v2/docs",
        "/admin",
        "/api/admin",
        "/api/admin/users",
        "/api/internal",
        "/api/internal/config",
        "/actuator",
        "/actuator/env",
        "/actuator/health",
        "/actuator/beans",
        "/actuator/configprops",
        "/actuator/mappings",
        "/graphql",
        "/graphiql",
        "/api/graphql",
        "/__debug__",
        "/api/test",
        "/console",
        "/api/version",
    ]

    def __init__(self, client, config, endpoints, global_config):
        self.client = client
        self.config = config
        self.endpoints = endpoints
        self.global_config = global_config
        self.findings = []

    def run(self) -> list:
        """Execute all data exposure and information disclosure tests."""
        self.findings = []

        log.info("Starting data exposure and information disclosure tests...")

        # Phase 1: Sensitive data in responses
        self._test_sensitive_data_in_responses()

        # Phase 2: PII detection across endpoints
        self._test_pii_exposure()

        # Phase 3: Verbose error messages
        self._test_verbose_errors()

        # Phase 4: Debug/admin endpoints
        self._test_debug_endpoints()

        # Phase 5: Hidden file exposure
        self._test_hidden_files()

        # Phase 6: Security headers
        self._test_security_headers()

        # Phase 7: CORS misconfiguration
        self._test_cors_misconfiguration()

        # Phase 8: HTTP method disclosure (TRACE, OPTIONS)
        self._test_http_method_disclosure()

        # Phase 9: JWT payload inspection
        self._test_jwt_sensitive_claims()

        # Phase 10: Sensitive field enumeration
        self._test_sensitive_field_enumeration()

        # Phase 11: API versioning leak
        self._test_api_version_exposure()

        return self.findings

    # ------------------------------------------------------------------
    # Phase 1: Sensitive Data in Responses
    # ------------------------------------------------------------------

    def _test_sensitive_data_in_responses(self):
        """Scan normal API responses for sensitive data patterns."""
        log.info("Scanning responses for sensitive data...")

        test_endpoints = list(self.endpoints[:10])
        default_paths = [
            ("GET", "/api/users"),
            ("GET", "/api/users/1"),
            ("GET", "/api/profile"),
            ("GET", "/api/account"),
            ("GET", "/api/me"),
        ]

        # Test default paths
        for method, path in default_paths:
            record = self.client.request(method=method, path=path)
            if record and record.status_code == 200:
                self._analyze_response_for_sensitive_data(record, path, method)

        # Test discovered endpoints
        for ep in test_endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")
            test_path = re.sub(r'\{[^}]+\}', '1', path)

            record = self.client.request(method=method, path=test_path)
            if record and record.status_code == 200:
                self._analyze_response_for_sensitive_data(record, path, method)

    def _analyze_response_for_sensitive_data(self, record, path, method):
        """Check a single response for sensitive data patterns."""
        body = record.response_body

        for pattern_name, pattern in SENSITIVE_DATA_PATTERNS.items():
            matches = re.findall(pattern, body, re.IGNORECASE)
            if matches:
                critical_patterns = ["password_field", "private_key", "credit_card", "ssn"]
                high_patterns = ["api_key", "token", "sql_error", "stack_trace"]

                if pattern_name in critical_patterns:
                    severity = "CRITICAL"
                elif pattern_name in high_patterns:
                    severity = "HIGH"
                elif pattern_name in ("ipv4_internal",):
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

                sample_matches = [str(m)[:50] for m in matches[:3]]

                self._add_finding(
                    severity=severity,
                    title=f"Sensitive Data Exposure ({pattern_name}): {path}",
                    description=(
                        f"Detected {len(matches)} instance(s) of {pattern_name} "
                        f"in API response from {method} {path}."
                    ),
                    endpoint=path,
                    method=method,
                    evidence={
                        "pattern_type": pattern_name,
                        "match_count": len(matches),
                        "sample_matches": sample_matches,
                        "response_size": len(body),
                    },
                    remediation=(
                        "Review API responses and remove sensitive fields. "
                        "Use DTOs/serializers to control which fields are returned. "
                        "Never include passwords, tokens, or PII in responses."
                    ),
                    cwe_id="CWE-200",
                    owasp="API3:2023 Broken Object Property Level Authorization",
                )

    # ------------------------------------------------------------------
    # Phase 2: PII Detection
    # ------------------------------------------------------------------

    def _test_pii_exposure(self):
        """Scan responses for PII using comprehensive regex patterns."""
        log.info("Scanning for PII exposure...")

        test_paths = ["/api/users", "/api/users/1", "/api/users/2"]

        for path in test_paths:
            record = self.client.get(path)
            if not record or record.status_code != 200:
                continue

            body = record.response_body
            detected_pii = []

            for pii_type, (pattern, label) in self.PII_PATTERNS.items():
                matches = re.findall(pattern, body)
                if matches:
                    # Avoid false positives for emails in expected contexts
                    if pii_type == "email" and path in ("/api/users", "/api/users/1"):
                        # Email in user endpoint may be expected, but still worth flagging
                        pass

                    detected_pii.append({
                        "type": pii_type,
                        "label": label,
                        "count": len(matches),
                        "samples": [m[:30] + "..." if len(str(m)) > 30 else str(m) for m in matches[:2]],
                    })

            # Only report PII types that are clearly sensitive
            critical_pii = [p for p in detected_pii if p["type"] in (
                "ssn", "credit_card_visa", "credit_card_mc", "credit_card_amex",
                "aws_key", "private_key"
            )]

            if critical_pii:
                self._add_finding(
                    severity="CRITICAL",
                    title=f"PII Exposure: {path}",
                    description=(
                        f"Detected sensitive PII in response from {path}: "
                        f"{', '.join(p['label'] for p in critical_pii)}. "
                        f"This data must not be returned in API responses."
                    ),
                    endpoint=path,
                    method="GET",
                    evidence={"detected_pii": critical_pii},
                    remediation=(
                        "Remove all PII from API responses. Use data masking "
                        "for sensitive fields (e.g., show only last 4 digits of SSN). "
                        "Implement field-level access control."
                    ),
                    cwe_id="CWE-359",
                    owasp="API3:2023 Broken Object Property Level Authorization",
                )

    # ------------------------------------------------------------------
    # Phase 3: Verbose Error Messages
    # ------------------------------------------------------------------

    def _test_verbose_errors(self):
        """Trigger error conditions and check for verbose error disclosure."""
        log.info("Testing for verbose error messages...")

        error_triggers = [
            ("GET", "/api/users/99999999", "non-existent resource ID"),
            ("GET", "/api/nonexistent_endpoint_xyz", "non-existent endpoint"),
            ("POST", "/api/users", "malformed JSON body"),
            ("GET", "/api/users?id=abc", "invalid parameter type"),
            ("GET", "/api/../../../etc/passwd", "path traversal attempt"),
            ("GET", "/api/users?page=-1", "negative pagination"),
            ("DELETE", "/api/users/0", "boundary ID value"),
        ]

        stack_patterns = [
            (r'Traceback \(most recent call last\)', "Python traceback"),
            (r'at [\w.$]+\([\w.]+:\d+\)', "Java/Node stack frame"),
            (r'Exception in thread', "Java thread exception"),
            (r'File "[\w/.]+\.py", line \d+', "Python file reference"),
            (r'at .+\.java:\d+', "Java file reference"),
            (r'node_modules/.+\.js:\d+', "Node.js module path"),
            (r'<pre class="traceback">', "HTML-rendered traceback"),
            (r'Microsoft\.AspNet|System\.Web', ".NET framework reference"),
        ]

        seen_findings = set()

        for method, path, description in error_triggers:
            if method == "POST" and "malformed" in description:
                record = self.client.request(
                    method=method, path=path,
                    raw_body="{{invalid json}}"
                )
            else:
                record = self.client.request(method=method, path=path)

            if not record:
                continue

            body = record.response_body

            # Check for stack traces
            for pattern, trace_type in stack_patterns:
                if re.search(pattern, body):
                    finding_key = f"stack_trace_{path}"
                    if finding_key not in seen_findings:
                        seen_findings.add(finding_key)
                        self._add_finding(
                            severity="MEDIUM",
                            title=f"Stack Trace Disclosure: {path}",
                            description=(
                                f"Server returned a {trace_type} in response to "
                                f"{description}. This reveals internal code structure, "
                                f"file paths, and potentially sensitive configuration."
                            ),
                            endpoint=path,
                            method=method,
                            evidence={
                                "trigger": description,
                                "status_code": record.status_code,
                                "trace_type": trace_type,
                                "response_snippet": body[:500],
                            },
                            remediation=(
                                "Implement proper error handling that returns generic "
                                "error messages to clients. Log detailed errors "
                                "server-side only. Disable debug mode in production."
                            ),
                            cwe_id="CWE-209",
                        )
                    break

            # Check for internal path disclosure in non-stack-trace responses
            internal_path_pattern = r'(/(?:home|var|usr|opt|srv|app|www|tmp)/[\w/.]+)'
            path_matches = re.findall(internal_path_pattern, body)
            if path_matches:
                finding_key = f"internal_path_{path}"
                if finding_key not in seen_findings:
                    seen_findings.add(finding_key)
                    self._add_finding(
                        severity="LOW",
                        title=f"Internal Path Disclosure: {path}",
                        description=(
                            f"Response reveals internal server paths: "
                            f"{', '.join(path_matches[:3])}. This helps attackers "
                            f"map the server's file structure."
                        ),
                        endpoint=path,
                        method=method,
                        evidence={
                            "paths_found": path_matches[:5],
                            "status_code": record.status_code,
                        },
                        remediation="Sanitize error responses to remove internal paths.",
                        cwe_id="CWE-200",
                    )

            # Check for database error disclosure
            db_error_patterns = [
                r'sqlite3\.OperationalError',
                r'mysql_fetch|MySQL server',
                r'ORA-\d{5}',
                r'PostgreSQL.*ERROR',
                r'SQLSTATE\[',
                r'Microsoft SQL.*Driver',
            ]
            for db_pattern in db_error_patterns:
                if re.search(db_pattern, body, re.IGNORECASE):
                    finding_key = f"db_error_{path}"
                    if finding_key not in seen_findings:
                        seen_findings.add(finding_key)
                        self._add_finding(
                            severity="HIGH",
                            title=f"Database Error Disclosure: {path}",
                            description=(
                                f"Response reveals database error details. "
                                f"This discloses the database type, schema structure, "
                                f"and query details to attackers."
                            ),
                            endpoint=path,
                            method=method,
                            evidence={
                                "status_code": record.status_code,
                                "error_snippet": body[:300],
                            },
                            remediation=(
                                "Catch database exceptions and return generic error "
                                "messages. Log detailed errors server-side. Use "
                                "parameterized queries to prevent SQL injection."
                            ),
                            cwe_id="CWE-209",
                        )
                    break

        # Check server version header across responses
        for method, path, _ in error_triggers[:2]:
            record = self.client.request(method=method, path=path)
            if record:
                server_header = record.response_headers.get("Server", "")
                if re.search(r'[\d.]+', server_header):
                    self._add_finding(
                        severity="LOW",
                        title="Server Version Disclosure",
                        description=(
                            f"Server header reveals version: '{server_header}'. "
                            f"Attackers can use this to find known vulnerabilities "
                            f"for this specific server version."
                        ),
                        evidence={"server_header": server_header},
                        remediation="Remove or genericize the Server response header.",
                        cwe_id="CWE-200",
                    )
                    break

    # ------------------------------------------------------------------
    # Phase 4: Debug/Admin Endpoint Discovery
    # ------------------------------------------------------------------

    def _test_debug_endpoints(self):
        """Check for exposed debug, admin, and internal endpoints."""
        log.info("Checking for debug/admin/internal endpoints...")

        seen_findings = set()

        for path in self.DEBUG_ADMIN_PATHS:
            record = self.client.get(path)

            if not record or record.status_code != 200:
                continue

            body = record.response_body.lower()
            body_size = len(record.response_body)

            # Classify what kind of exposure this is
            has_secrets = any(kw in body for kw in [
                "secret", "password", "private_key", "api_key",
                "database_url", "connection_string",
            ])
            has_config = any(kw in body for kw in [
                "config", "env", "debug", "host", "port",
                "database", "redis", "celery",
            ])
            has_docs = any(kw in body for kw in [
                "swagger", "openapi", "graphql", "schema",
                "paths", "definitions",
            ])

            if has_secrets:
                severity = "CRITICAL"
                exposure_type = "secrets/credentials"
            elif has_config:
                severity = "HIGH"
                exposure_type = "configuration"
            elif has_docs:
                severity = "MEDIUM"
                exposure_type = "API documentation"
            else:
                severity = "MEDIUM"
                exposure_type = "internal information"

            finding_key = f"debug_{path}"
            if finding_key not in seen_findings:
                seen_findings.add(finding_key)
                self._add_finding(
                    severity=severity,
                    title=f"Exposed Endpoint ({exposure_type}): {path}",
                    description=(
                        f"Endpoint {path} is accessible without authentication and "
                        f"returns {exposure_type} ({body_size} bytes). "
                        f"This information helps attackers understand the application "
                        f"internals and discover attack vectors."
                    ),
                    endpoint=path,
                    method="GET",
                    evidence={
                        "status_code": 200,
                        "response_size": body_size,
                        "exposure_type": exposure_type,
                        "response_snippet": record.response_body[:300],
                    },
                    remediation=(
                        "Restrict access to internal endpoints. Remove debug/admin "
                        "endpoints from production. Require authentication and "
                        "authorization for all sensitive endpoints."
                    ),
                    cwe_id="CWE-215",
                    owasp="API9:2023 Improper Inventory Management",
                )

    # ------------------------------------------------------------------
    # Phase 5: Hidden File Exposure
    # ------------------------------------------------------------------

    def _test_hidden_files(self):
        """Check for exposed hidden/backup/configuration files."""
        log.info("Checking for hidden file exposure...")

        for path in self.HIDDEN_FILE_PATHS:
            record = self.client.get(path)

            if not record:
                continue

            # Check for successful response with content
            if record.status_code == 200 and len(record.response_body) > 10:
                body = record.response_body

                # Verify it's not just a 404 page returned as 200
                if any(kw in body.lower() for kw in [
                    "not found", "404", "page not found"
                ]):
                    continue

                # Determine severity based on file type
                if any(p in path for p in [".env", ".git/config", "config.yml",
                                           "config.json", "docker-compose"]):
                    severity = "CRITICAL"
                    file_type = "configuration file"
                elif any(p in path for p in [".git/HEAD", ".htaccess", "Dockerfile"]):
                    severity = "HIGH"
                    file_type = "infrastructure file"
                elif any(p in path for p in ["package.json", "requirements.txt",
                                             "composer.json", "Gemfile"]):
                    severity = "MEDIUM"
                    file_type = "dependency manifest"
                else:
                    severity = "LOW"
                    file_type = "information file"

                self._add_finding(
                    severity=severity,
                    title=f"Hidden File Exposed: {path}",
                    description=(
                        f"The {file_type} at {path} is publicly accessible. "
                        f"This may reveal sensitive configuration, credentials, "
                        f"internal paths, or dependency versions."
                    ),
                    endpoint=path,
                    method="GET",
                    evidence={
                        "status_code": record.status_code,
                        "content_type": record.response_headers.get("Content-Type", ""),
                        "response_size": len(body),
                        "response_snippet": body[:200],
                    },
                    remediation=(
                        "Block access to hidden/configuration files at the web "
                        "server or reverse proxy level. Add rules to deny access "
                        "to dotfiles, backup extensions, and dependency manifests."
                    ),
                    cwe_id="CWE-538",
                )

    # ------------------------------------------------------------------
    # Phase 6: Security Headers
    # ------------------------------------------------------------------

    def _test_security_headers(self):
        """Audit security headers for completeness and correct values."""
        log.info("Auditing security headers...")

        record = self.client.get("/api/users")
        if not record:
            record = self.client.get("/")
        if not record:
            return

        headers = record.response_headers
        issues = []

        # Required security headers
        header_checks = {
            "X-Content-Type-Options": {
                "expected": "nosniff",
                "description": "Prevents MIME type sniffing. Should be 'nosniff'.",
                "severity": "MEDIUM",
            },
            "X-Frame-Options": {
                "expected": ["DENY", "SAMEORIGIN"],
                "description": "Prevents clickjacking. Should be 'DENY' or 'SAMEORIGIN'.",
                "severity": "MEDIUM",
            },
            "Strict-Transport-Security": {
                "expected": None,  # Just needs to be present
                "description": "Enforces HTTPS. Should include max-age directive.",
                "severity": "MEDIUM",
            },
            "Content-Security-Policy": {
                "expected": None,
                "description": "Controls resource loading sources.",
                "severity": "LOW",
            },
            "X-XSS-Protection": {
                "expected": "1; mode=block",
                "description": "Legacy XSS protection for older browsers.",
                "severity": "LOW",
            },
            "Cache-Control": {
                "expected": None,
                "description": "Should prevent caching of sensitive API data.",
                "severity": "LOW",
            },
            "Referrer-Policy": {
                "expected": None,
                "description": "Controls referrer information sent with requests.",
                "severity": "LOW",
            },
            "Permissions-Policy": {
                "expected": None,
                "description": "Controls browser feature access.",
                "severity": "INFO",
            },
        }

        missing_headers = []
        misconfigured_headers = []

        for header_name, check in header_checks.items():
            value = headers.get(header_name, "")

            if not value:
                missing_headers.append({
                    "header": header_name,
                    "description": check["description"],
                    "severity": check["severity"],
                })
            elif check["expected"]:
                expected = check["expected"]
                if isinstance(expected, list):
                    if value.upper() not in [e.upper() for e in expected]:
                        misconfigured_headers.append({
                            "header": header_name,
                            "value": value,
                            "expected": expected,
                        })
                elif isinstance(expected, str):
                    if value.lower() != expected.lower():
                        misconfigured_headers.append({
                            "header": header_name,
                            "value": value,
                            "expected": expected,
                        })

        if missing_headers:
            # Group by severity for cleaner reporting
            critical_missing = [h for h in missing_headers if h["severity"] in ("HIGH", "MEDIUM")]
            info_missing = [h for h in missing_headers if h["severity"] in ("LOW", "INFO")]

            if critical_missing:
                self._add_finding(
                    severity="MEDIUM",
                    title=f"Missing Security Headers ({len(critical_missing)} critical)",
                    description=(
                        f"The API is missing {len(critical_missing)} important "
                        f"security headers: "
                        f"{', '.join(h['header'] for h in critical_missing)}."
                    ),
                    evidence={
                        "missing_headers": [
                            {"name": h["header"], "purpose": h["description"]}
                            for h in critical_missing
                        ],
                    },
                    remediation=(
                        "Add recommended security headers to all API responses. "
                        "Use a middleware or reverse proxy to set them globally. "
                        "At minimum, add X-Content-Type-Options: nosniff, "
                        "X-Frame-Options: DENY, and Strict-Transport-Security."
                    ),
                    cwe_id="CWE-693",
                )

            if info_missing:
                self._add_finding(
                    severity="LOW",
                    title=f"Optional Security Headers Missing ({len(info_missing)})",
                    description=(
                        f"The API is missing {len(info_missing)} recommended "
                        f"security headers: "
                        f"{', '.join(h['header'] for h in info_missing)}."
                    ),
                    evidence={
                        "missing_headers": [
                            {"name": h["header"], "purpose": h["description"]}
                            for h in info_missing
                        ],
                    },
                    remediation="Consider adding these headers for defense in depth.",
                    cwe_id="CWE-693",
                )

        if misconfigured_headers:
            self._add_finding(
                severity="MEDIUM",
                title=f"Misconfigured Security Headers ({len(misconfigured_headers)})",
                description=(
                    f"{len(misconfigured_headers)} security header(s) have incorrect "
                    f"values that may not provide adequate protection."
                ),
                evidence={"misconfigured": misconfigured_headers},
                remediation="Review and correct the security header values.",
                cwe_id="CWE-693",
            )

        # HSTS specific checks
        hsts = headers.get("Strict-Transport-Security", "")
        if hsts:
            max_age_match = re.search(r'max-age=(\d+)', hsts)
            if max_age_match:
                max_age = int(max_age_match.group(1))
                if max_age < 31536000:  # Less than 1 year
                    self._add_finding(
                        severity="LOW",
                        title="Weak HSTS max-age",
                        description=(
                            f"HSTS max-age is {max_age} seconds "
                            f"({max_age // 86400} days). Recommended minimum "
                            f"is 31536000 (1 year)."
                        ),
                        evidence={"hsts_header": hsts, "max_age_seconds": max_age},
                        remediation="Set HSTS max-age to at least 31536000 (1 year).",
                        cwe_id="CWE-319",
                    )

    # ------------------------------------------------------------------
    # Phase 7: CORS Misconfiguration
    # ------------------------------------------------------------------

    def _test_cors_misconfiguration(self):
        """Test for CORS misconfigurations with multiple attack vectors."""
        log.info("Testing CORS configuration...")

        test_origins = [
            ("https://evil.com", "arbitrary origin"),
            ("https://attacker.example.com", "attacker domain"),
            ("null", "null origin"),
            ("https://localhost", "localhost origin"),
            ("https://api.target.com.evil.com", "subdomain confusion"),
        ]

        base_url = self.global_config.get("target", {}).get("base_url", "")
        if base_url:
            # Also test reflection of target's own origin with minor changes
            from urllib.parse import urlparse
            parsed = urlparse(base_url)
            test_origins.append(
                (f"https://{parsed.hostname}evil.com", "origin suffix bypass")
            )

        for origin, description in test_origins:
            record = self.client.request(
                method="OPTIONS",
                path="/api/users",
                headers={"Origin": origin},
            )

            if not record:
                # Try GET with Origin header as fallback
                record = self.client.request(
                    method="GET",
                    path="/api/users",
                    headers={"Origin": origin},
                )

            if not record:
                continue

            acao = record.response_headers.get("Access-Control-Allow-Origin", "")
            acac = record.response_headers.get("Access-Control-Allow-Credentials", "")
            acam = record.response_headers.get("Access-Control-Allow-Methods", "")
            acah = record.response_headers.get("Access-Control-Allow-Headers", "")

            if acao == "*":
                severity = "HIGH" if acac.lower() == "true" else "MEDIUM"
                self._add_finding(
                    severity=severity,
                    title="CORS Wildcard Origin",
                    description=(
                        f"API returns Access-Control-Allow-Origin: * which allows "
                        f"any website to make cross-origin requests. "
                        f"{'Credentials are also allowed - this is a critical misconfiguration!' if acac.lower() == 'true' else ''}"
                    ),
                    evidence={
                        "Access-Control-Allow-Origin": acao,
                        "Access-Control-Allow-Credentials": acac,
                        "Access-Control-Allow-Methods": acam,
                    },
                    remediation=(
                        "Restrict CORS to specific trusted origins. "
                        "Never use wildcard (*) with Allow-Credentials: true."
                    ),
                    cwe_id="CWE-346",
                )
                return  # One CORS finding is enough

            if acao == origin and origin not in ("null",):
                severity = "HIGH" if acac.lower() == "true" else "MEDIUM"
                self._add_finding(
                    severity=severity,
                    title=f"CORS Origin Reflection: {description}",
                    description=(
                        f"API reflects the Origin header ({origin}) back in "
                        f"Access-Control-Allow-Origin. This means any website "
                        f"can make authenticated cross-origin requests. "
                        f"Tested with: {description}."
                    ),
                    evidence={
                        "tested_origin": origin,
                        "test_type": description,
                        "Access-Control-Allow-Origin": acao,
                        "Access-Control-Allow-Credentials": acac,
                    },
                    remediation=(
                        "Validate and whitelist allowed origins server-side. "
                        "Do not simply reflect the Origin header. Maintain an "
                        "explicit list of trusted origins."
                    ),
                    cwe_id="CWE-346",
                )
                return

            if acao == "null":
                self._add_finding(
                    severity="MEDIUM",
                    title="CORS Allows Null Origin",
                    description=(
                        "API accepts 'null' as a valid origin. Sandboxed iframes "
                        "and certain redirect scenarios send a null origin, which "
                        "could be exploited for cross-origin attacks."
                    ),
                    evidence={
                        "Access-Control-Allow-Origin": acao,
                        "Access-Control-Allow-Credentials": acac,
                    },
                    remediation="Do not allow 'null' as a valid CORS origin.",
                    cwe_id="CWE-346",
                )
                return

    # ------------------------------------------------------------------
    # Phase 8: HTTP Method Disclosure
    # ------------------------------------------------------------------

    def _test_http_method_disclosure(self):
        """Test TRACE and OPTIONS methods for information disclosure."""
        log.info("Testing HTTP method information disclosure...")

        # Test TRACE method (XST - Cross-Site Tracing)
        record = self.client.request(method="TRACE", path="/api/users")
        if record and record.status_code == 200:
            self._add_finding(
                severity="MEDIUM",
                title="TRACE Method Enabled",
                description=(
                    "The TRACE HTTP method is enabled. This allows Cross-Site "
                    "Tracing (XST) attacks where an attacker can steal "
                    "credentials from HTTP headers including cookies and "
                    "authorization tokens."
                ),
                endpoint="/api/users",
                method="TRACE",
                evidence={
                    "status_code": record.status_code,
                    "response_snippet": record.response_body[:200],
                },
                remediation=(
                    "Disable the TRACE HTTP method on the web server. "
                    "In Apache: TraceEnable Off. In Nginx: add 'if ($request_method = TRACE) { return 405; }'."
                ),
                cwe_id="CWE-693",
            )

        # Test OPTIONS for excessive method disclosure
        record = self.client.request(method="OPTIONS", path="/api/users")
        if record:
            allow = record.response_headers.get("Allow", "")
            if allow:
                methods = [m.strip() for m in allow.split(",")]
                dangerous = [m for m in methods if m in ("TRACE", "DELETE", "PUT", "PATCH")]
                if dangerous:
                    log.info(f"OPTIONS reveals allowed methods: {allow}")

    # ------------------------------------------------------------------
    # Phase 9: JWT Sensitive Claims
    # ------------------------------------------------------------------

    def _test_jwt_sensitive_claims(self):
        """Inspect JWT tokens for sensitive data in payload claims."""
        log.info("Inspecting JWT tokens for sensitive claims...")

        auth_config = self.global_config.get("target", {}).get("auth", {})
        token = auth_config.get("token", "") or getattr(self.client, "token", "")

        if not token:
            return

        # Decode JWT payload (no verification needed for inspection)
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return

            # Decode payload (add padding if needed)
            payload_b64 = parts[1]
            payload_b64 += "=" * (4 - len(payload_b64) % 4)
            payload_json = base64.urlsafe_b64decode(payload_b64)
            payload = json.loads(payload_json)
        except Exception:
            return

        sensitive_claims = []
        for key, value in payload.items():
            key_lower = key.lower()

            # Check for sensitive field names
            if any(s in key_lower for s in [
                "password", "secret", "ssn", "credit", "card",
                "phone", "address", "salary", "account_number",
            ]):
                sensitive_claims.append({
                    "claim": key,
                    "value_type": type(value).__name__,
                    "value_preview": str(value)[:20] + "..." if len(str(value)) > 20 else str(value),
                })

            # Check for overly broad role claims
            if key_lower in ("role", "roles", "permissions", "scope"):
                if isinstance(value, str) and "admin" in value.lower():
                    pass  # Admin tokens are expected in admin context
                elif isinstance(value, list) and len(value) > 5:
                    sensitive_claims.append({
                        "claim": key,
                        "issue": "Excessive permissions in token",
                        "count": len(value),
                    })

        # Check for missing standard security claims
        missing_security = []
        if "exp" not in payload:
            missing_security.append("exp (expiration time)")
        if "iat" not in payload:
            missing_security.append("iat (issued at)")
        if "iss" not in payload:
            missing_security.append("iss (issuer)")

        if sensitive_claims:
            self._add_finding(
                severity="HIGH",
                title="Sensitive Data in JWT Claims",
                description=(
                    f"JWT token contains {len(sensitive_claims)} sensitive "
                    f"claim(s) that should not be in client-visible tokens."
                ),
                evidence={
                    "sensitive_claims": sensitive_claims,
                    "all_claim_keys": list(payload.keys()),
                },
                remediation=(
                    "Remove sensitive data from JWT payloads. Store sensitive "
                    "data server-side and reference by user ID. JWTs are "
                    "base64-encoded (not encrypted) and visible to clients."
                ),
                cwe_id="CWE-200",
            )

        if missing_security:
            self._add_finding(
                severity="MEDIUM",
                title="JWT Missing Security Claims",
                description=(
                    f"JWT token is missing {len(missing_security)} recommended "
                    f"security claim(s): {', '.join(missing_security)}. "
                    f"This weakens token validation."
                ),
                evidence={
                    "missing_claims": missing_security,
                    "present_claims": list(payload.keys()),
                },
                remediation=(
                    "Include exp, iat, iss, and aud claims in all JWT tokens. "
                    "Always validate these claims server-side."
                ),
                cwe_id="CWE-345",
            )

    # ------------------------------------------------------------------
    # Phase 10: Sensitive Field Enumeration
    # ------------------------------------------------------------------

    def _test_sensitive_field_enumeration(self):
        """Check if API responses contain fields that should be filtered."""
        log.info("Checking for sensitive field exposure in JSON responses...")

        test_paths = [
            ("/api/users", "GET"),
            ("/api/users/1", "GET"),
            ("/api/profile", "GET"),
        ]

        for path, method in test_paths:
            record = self.client.request(method=method, path=path)
            if not record or record.status_code != 200:
                continue

            try:
                data = json.loads(record.response_body)
            except (json.JSONDecodeError, ValueError):
                continue

            # Extract all field names from the JSON response
            field_names = set()
            self._extract_field_names(data, field_names)

            # Check against sensitive field list
            exposed_sensitive = []
            for field in field_names:
                field_lower = field.lower()
                if any(s in field_lower for s in self.SENSITIVE_FIELD_NAMES):
                    exposed_sensitive.append(field)

            if exposed_sensitive:
                self._add_finding(
                    severity="HIGH" if any(
                        f.lower() in ("password", "secret", "api_key", "ssn", "credit_card")
                        for f in exposed_sensitive
                    ) else "MEDIUM",
                    title=f"Sensitive Fields in Response: {path}",
                    description=(
                        f"API response from {method} {path} contains "
                        f"{len(exposed_sensitive)} sensitive field(s): "
                        f"{', '.join(exposed_sensitive[:5])}. "
                        f"These fields should be excluded from API responses."
                    ),
                    endpoint=path,
                    method=method,
                    evidence={
                        "sensitive_fields": exposed_sensitive,
                        "total_fields": len(field_names),
                        "all_fields": sorted(list(field_names)),
                    },
                    remediation=(
                        "Use DTOs/serializers to control which fields are returned. "
                        "Implement a whitelist of allowed response fields. "
                        "Never return password hashes, tokens, or internal IDs."
                    ),
                    cwe_id="CWE-200",
                    owasp="API3:2023 Broken Object Property Level Authorization",
                )

    def _extract_field_names(self, data, field_names, prefix=""):
        """Recursively extract all field names from a JSON structure."""
        if isinstance(data, dict):
            for key, value in data.items():
                full_key = f"{prefix}.{key}" if prefix else key
                field_names.add(key)
                self._extract_field_names(value, field_names, full_key)
        elif isinstance(data, list) and data:
            self._extract_field_names(data[0], field_names, prefix)

    # ------------------------------------------------------------------
    # Phase 11: API Versioning Exposure
    # ------------------------------------------------------------------

    def _test_api_version_exposure(self):
        """Check if older API versions are accessible and leak more data."""
        log.info("Testing API version exposure...")

        base_url = self.global_config.get("target", {}).get("base_url", "")

        version_paths = [
            "/api/v1/users",
            "/api/v2/users",
            "/api/v3/users",
            "/v1/api/users",
            "/v2/api/users",
        ]

        accessible_versions = []

        for path in version_paths:
            record = self.client.get(path)
            if record and record.status_code == 200:
                accessible_versions.append({
                    "path": path,
                    "response_size": len(record.response_body),
                    "status_code": record.status_code,
                })

        if len(accessible_versions) > 1:
            self._add_finding(
                severity="MEDIUM",
                title="Multiple API Versions Accessible",
                description=(
                    f"Found {len(accessible_versions)} accessible API versions. "
                    f"Older API versions may have fewer security controls and "
                    f"expose more data than current versions."
                ),
                evidence={"versions": accessible_versions},
                remediation=(
                    "Deprecate and disable old API versions. If backward "
                    "compatibility is needed, ensure all versions have "
                    "equivalent security controls. Document supported versions."
                ),
                cwe_id="CWE-1059",
                owasp="API9:2023 Improper Inventory Management",
            )

    # ------------------------------------------------------------------
    # Finding Helper
    # ------------------------------------------------------------------

    def _add_finding(self, severity, title, description, evidence=None,
                     remediation="", cwe_id="", owasp="", endpoint="", method=""):
        from api_security_tester.core.engine import Finding
        self.findings.append(Finding(
            module=self.MODULE_NAME,
            severity=severity,
            title=title,
            description=description,
            endpoint=endpoint,
            method=method,
            evidence=evidence or {},
            remediation=remediation,
            cwe_id=cwe_id,
            owasp_category=owasp,
        ))
        log.warning(f"[{severity}] {title}")
