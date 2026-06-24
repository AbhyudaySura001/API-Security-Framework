"""
Input Fuzzing Engine with Payload Mutation.

Enhanced Week 3 implementation with:
- Payload mutation engine (encoding chains, obfuscation)
- Schema-driven smart fuzzing (type-aware mutations)
- Multiple injection categories (SQLi, XSS, cmd, NoSQL, SSRF, template, path traversal)
- Response anomaly detection
- Parameter-level and body-level fuzzing
- Header injection fuzzing
- Content-Type confusion testing

OWASP API Security Top 10: API3 - Broken Object Property Level Authorization
                            API8 - Security Misconfiguration
"""

import json
import re
import time
from api_security_tester.utils.logger import log
from api_security_tester.utils.payloads import (
    SQL_INJECTION_PAYLOADS,
    NOSQL_INJECTION_PAYLOADS,
    XSS_PAYLOADS,
    COMMAND_INJECTION_PAYLOADS,
    SSRF_PAYLOADS,
    PATH_TRAVERSAL_PAYLOADS,
    TEMPLATE_INJECTION_PAYLOADS,
    FORMAT_STRING_PAYLOADS,
    TYPE_CONFUSION_PAYLOADS,
    BOUNDARY_VALUE_PAYLOADS,
    PayloadMutator,
)
from api_security_tester.utils.response_analyzer import (
    ResponseFingerprint,
    compare_responses,
    detect_error_disclosure,
)


class FuzzerModule:
    """
    Advanced fuzzing engine with payload mutation and anomaly detection.
    """

    MODULE_NAME = "fuzzer"

    def __init__(self, client, config, endpoints, global_config):
        self.client = client
        self.config = config
        self.endpoints = endpoints
        self.global_config = global_config
        self.findings = []
        self.max_payloads = config.get("max_payloads_per_param", 15)
        self.use_mutations = config.get("use_mutations", True)
        self.max_mutations = config.get("max_mutations_per_payload", 3)

    def run(self) -> list:
        """Execute all fuzzing tests."""
        self.findings = []

        test_endpoints = self._get_fuzzable_endpoints()
        if not test_endpoints:
            log.info("No fuzzable endpoints found, using defaults")
            test_endpoints = self._default_fuzz_targets()

        log.info(f"Fuzzing {len(test_endpoints)} endpoints")

        for ep_info in test_endpoints:
            # Establish baseline response for anomaly detection
            baseline = self._get_baseline(ep_info)

            if self.config.get("test_sql_injection", True):
                self._fuzz_category(ep_info, "sqli", SQL_INJECTION_PAYLOADS,
                                    self._detect_sqli, baseline)

            if self.config.get("test_nosql_injection", True):
                self._fuzz_category(ep_info, "nosql", NOSQL_INJECTION_PAYLOADS,
                                    self._detect_nosql, baseline)

            if self.config.get("test_xss", True):
                self._fuzz_category(ep_info, "xss", XSS_PAYLOADS,
                                    self._detect_xss, baseline)

            if self.config.get("test_command_injection", True):
                self._fuzz_category(ep_info, "cmdi", COMMAND_INJECTION_PAYLOADS,
                                    self._detect_cmdi, baseline)

            if self.config.get("test_ssrf", True):
                self._fuzz_ssrf(ep_info, baseline)

            if self.config.get("test_path_traversal", True):
                self._fuzz_category(ep_info, "path_traversal",
                                    PATH_TRAVERSAL_PAYLOADS,
                                    self._detect_path_traversal, baseline)

            if self.config.get("test_template_injection", True):
                self._fuzz_category(ep_info, "ssti",
                                    TEMPLATE_INJECTION_PAYLOADS,
                                    self._detect_template_injection, baseline)

            if self.config.get("test_type_confusion", True):
                self._fuzz_type_confusion(ep_info, baseline)

            if self.config.get("test_boundary_values", True):
                self._fuzz_boundary_values(ep_info, baseline)

        # Content-Type confusion test (once, not per-endpoint)
        if self.config.get("test_content_type", True):
            self._test_content_type_confusion()

        return self.findings

    # ------------------------------------------------------------------
    # Endpoint Discovery
    # ------------------------------------------------------------------

    def _get_fuzzable_endpoints(self) -> list:
        fuzzable = []
        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")
            params = ep.parameters if hasattr(ep, "parameters") else []
            body = ep.request_body if hasattr(ep, "request_body") else {}

            param_names = []
            for p in params:
                loc = p.location if hasattr(p, "location") else p.get("in", "")
                name = p.name if hasattr(p, "name") else p.get("name", "")
                if loc == "query":
                    param_names.append(name)

            body_fields = self._extract_body_fields(body)

            if param_names or body_fields or method in ("POST", "PUT", "PATCH"):
                fuzzable.append({
                    "path": path,
                    "method": method,
                    "query_params": param_names,
                    "body_fields": body_fields,
                    "body_schema": body.get("schema", {}) if body else {},
                })

        return fuzzable

    def _default_fuzz_targets(self) -> list:
        return [
            {"path": "/api/users", "method": "POST", "query_params": [],
             "body_fields": ["username", "email", "password"], "body_schema": {}},
            {"path": "/api/search", "method": "GET",
             "query_params": ["q", "query", "search"],
             "body_fields": [], "body_schema": {}},
            {"path": "/api/auth/login", "method": "POST", "query_params": [],
             "body_fields": ["username", "password"], "body_schema": {}},
        ]

    def _extract_body_fields(self, body_schema: dict) -> list:
        if not body_schema:
            return []
        schema = body_schema.get("schema", body_schema)
        return list(schema.get("properties", {}).keys())

    def _get_baseline(self, ep_info: dict):
        """Get a baseline response for anomaly comparison."""
        if ep_info["query_params"]:
            params = {p: "test" for p in ep_info["query_params"]}
            record = self.client.request(
                method=ep_info["method"], path=ep_info["path"], params=params)
        elif ep_info["method"] in ("POST", "PUT", "PATCH") and ep_info["body_fields"]:
            body = {f: "test" for f in ep_info["body_fields"]}
            record = self.client.request(
                method=ep_info["method"], path=ep_info["path"], json_body=body)
        else:
            record = self.client.request(
                method=ep_info["method"], path=ep_info["path"])
        return ResponseFingerprint.from_record(record)

    # ------------------------------------------------------------------
    # Generic Category Fuzzer with Mutation Support
    # ------------------------------------------------------------------

    def _fuzz_category(self, ep_info, category, payloads, detector, baseline):
        """
        Generic fuzzing loop: send payloads + mutations, detect via callback.

        Args:
            ep_info: Endpoint information dict
            category: Category name for logging
            payloads: List of payload strings
            detector: Callable(record, payload, ep_info, baseline) -> Finding or None
            baseline: Baseline ResponseFingerprint
        """
        log.info(f"Fuzzing {category} on {ep_info['method']} {ep_info['path']}")
        found = False

        for payload in payloads[:self.max_payloads]:
            if found:
                break

            # Send original payload
            all_payloads = [(f"{category}_original", payload)]

            # Generate mutations
            if self.use_mutations and isinstance(payload, str):
                mutations = PayloadMutator.mutate(payload,
                                                   max_variants=self.max_mutations)
                all_payloads.extend(mutations)

            for variant_name, variant_payload in all_payloads:
                if found:
                    break

                records = self._send_payload(ep_info, variant_payload)
                for record in records:
                    if not record:
                        continue

                    finding = detector(record, variant_payload, ep_info, baseline)
                    if finding:
                        found = True
                        break

                    # Also check for error disclosure on every response
                    fp = ResponseFingerprint.from_record(record)
                    if fp:
                        disclosures = detect_error_disclosure(fp)
                        for disc in disclosures:
                            if disc["type"] == "sql_error" and category != "sqli":
                                self._add_finding(
                                    severity=disc["severity"],
                                    title=f"Error Disclosure ({disc['type']}): {ep_info['path']}",
                                    description=(
                                        f"{disc['message']} triggered by {category} payload. "
                                        f"Payload: {str(variant_payload)[:80]}"
                                    ),
                                    endpoint=ep_info["path"],
                                    method=ep_info["method"],
                                    evidence={
                                        "payload": str(variant_payload)[:200],
                                        "variant": variant_name,
                                        "disclosure_type": disc["type"],
                                    },
                                    cwe_id="CWE-209",
                                )

    # ------------------------------------------------------------------
    # Detectors (one per injection category)
    # ------------------------------------------------------------------

    def _detect_sqli(self, record, payload, ep_info, baseline):
        sql_patterns = [
            r'(SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL|sqlite3)',
            r'(syntax error|unexpected token|unterminated)',
            r'(SQLSTATE|mysql_num_rows|pg_query)',
            r'(Microsoft OLE DB|ODBC SQL Server)',
            r'(sqlite3\.OperationalError|Unclosed quotation)',
        ]
        for pattern in sql_patterns:
            if re.search(pattern, record.response_body, re.IGNORECASE):
                self._add_finding(
                    severity="CRITICAL",
                    title=f"SQL Injection: {ep_info['path']}",
                    description=(
                        f"SQL error message in response. "
                        f"Payload: {str(payload)[:60]}"
                    ),
                    endpoint=ep_info["path"],
                    method=ep_info["method"],
                    evidence={
                        "payload": str(payload)[:200],
                        "response_snippet": record.response_body[:300],
                        "status_code": record.status_code,
                        "matched_pattern": pattern,
                    },
                    remediation="Use parameterized queries. Never concatenate user input into SQL.",
                    cwe_id="CWE-89",
                    owasp="API8:2023 Security Misconfiguration",
                )
                return True

        # Time-based blind SQLi
        if record.elapsed_ms > 5000 and any(
            kw in str(payload).upper() for kw in ["SLEEP", "WAITFOR", "PG_SLEEP"]
        ):
            self._add_finding(
                severity="HIGH",
                title=f"Time-Based SQL Injection: {ep_info['path']}",
                description=(
                    f"Response delayed {record.elapsed_ms:.0f}ms with "
                    f"time-based SQLi payload."
                ),
                endpoint=ep_info["path"],
                method=ep_info["method"],
                evidence={"payload": str(payload)[:200],
                          "response_time_ms": record.elapsed_ms},
                cwe_id="CWE-89",
            )
            return True
        return None

    def _detect_nosql(self, record, payload, ep_info, baseline):
        """Detect NoSQL injection via response anomalies."""
        if baseline is None:
            return None

        fp = ResponseFingerprint.from_record(record)
        if fp is None:
            return None

        # NoSQL injection often returns data when it shouldn't,
        # or returns more data than baseline
        if (baseline.status_code in (400, 401, 403)
                and fp.status_code == 200
                and fp.body_length > 50):
            self._add_finding(
                severity="HIGH",
                title=f"NoSQL Injection: {ep_info['path']}",
                description=(
                    f"NoSQL operator payload bypassed validation. "
                    f"Baseline returned {baseline.status_code}, "
                    f"injected request returned {fp.status_code}."
                ),
                endpoint=ep_info["path"],
                method=ep_info["method"],
                evidence={
                    "payload": str(payload)[:200],
                    "baseline_status": baseline.status_code,
                    "injected_status": fp.status_code,
                    "body_length": fp.body_length,
                },
                remediation=(
                    "Sanitize input for NoSQL operators ($gt, $ne, $regex, etc). "
                    "Use parameterized queries with your NoSQL database."
                ),
                cwe_id="CWE-943",
            )
            return True

        # Check for MongoDB-style error messages
        nosql_patterns = [
            r'(MongoError|MongoDB|mongoose)',
            r'(\$where|bad query|BSONObj)',
            r'(CastError|ValidationError.*Schema)',
        ]
        for pattern in nosql_patterns:
            if re.search(pattern, record.response_body, re.IGNORECASE):
                self._add_finding(
                    severity="CRITICAL",
                    title=f"NoSQL Error Disclosure: {ep_info['path']}",
                    description=f"NoSQL error exposed. Payload: {str(payload)[:60]}",
                    endpoint=ep_info["path"],
                    method=ep_info["method"],
                    evidence={"payload": str(payload)[:200],
                              "matched_pattern": pattern},
                    cwe_id="CWE-943",
                )
                return True
        return None

    def _detect_xss(self, record, payload, ep_info, baseline):
        if not isinstance(payload, str):
            return None
        if payload in record.response_body:
            content_type = record.response_headers.get("Content-Type", "")
            severity = "HIGH" if "html" in content_type.lower() else "MEDIUM"
            self._add_finding(
                severity=severity,
                title=f"Reflected XSS: {ep_info['path']}",
                description=(
                    f"XSS payload reflected unencoded. Content-Type: {content_type}. "
                    f"{'Directly exploitable.' if 'html' in content_type.lower() else 'May be exploitable if rendered.'}"
                ),
                endpoint=ep_info["path"],
                method=ep_info["method"],
                evidence={
                    "payload": payload[:200],
                    "content_type": content_type,
                    "reflected": True,
                },
                remediation="Encode output. Set Content-Type: application/json. Add CSP headers.",
                cwe_id="CWE-79",
                owasp="API8:2023 Security Misconfiguration",
            )
            return True
        return None

    def _detect_cmdi(self, record, payload, ep_info, baseline):
        cmd_patterns = [
            r'(root:|\/bin\/bash|\/bin\/sh)',
            r'(uid=\d+|gid=\d+)',
            r'(total \d+|drwx)',
        ]
        for pattern in cmd_patterns:
            if re.search(pattern, record.response_body):
                self._add_finding(
                    severity="CRITICAL",
                    title=f"Command Injection: {ep_info['path']}",
                    description=f"OS command output in response. Payload: {str(payload)[:60]}",
                    endpoint=ep_info["path"],
                    method=ep_info["method"],
                    evidence={"payload": str(payload)[:200],
                              "response_snippet": record.response_body[:300]},
                    remediation="Never pass user input to OS commands.",
                    cwe_id="CWE-78",
                )
                return True

        if record.elapsed_ms > 5000 and "sleep" in str(payload).lower():
            self._add_finding(
                severity="HIGH",
                title=f"Blind Command Injection: {ep_info['path']}",
                description=f"Response delayed {record.elapsed_ms:.0f}ms with sleep payload.",
                endpoint=ep_info["path"],
                evidence={"payload": str(payload)[:200],
                          "elapsed_ms": record.elapsed_ms},
                cwe_id="CWE-78",
            )
            return True
        return None

    def _detect_path_traversal(self, record, payload, ep_info, baseline):
        traversal_patterns = [
            r'(root:.*:/bin/|daemon:.*:/usr)',
            r'(\[boot loader\]|\[fonts\])',  # Windows
            r'(<!DOCTYPE|<html|<head)',       # Web root files
        ]
        for pattern in traversal_patterns:
            if re.search(pattern, record.response_body):
                self._add_finding(
                    severity="CRITICAL",
                    title=f"Path Traversal: {ep_info['path']}",
                    description=f"File content in response. Payload: {str(payload)[:60]}",
                    endpoint=ep_info["path"],
                    method=ep_info["method"],
                    evidence={"payload": str(payload)[:200],
                              "response_snippet": record.response_body[:300]},
                    remediation="Validate file paths. Use allowlists. Never concat user input into paths.",
                    cwe_id="CWE-22",
                )
                return True
        return None

    def _detect_template_injection(self, record, payload, ep_info, baseline):
        """Detect SSTI by checking if template expressions are evaluated."""
        if not isinstance(payload, str):
            return None

        # Check for evaluated math expressions
        if "{{7*7}}" in payload or "${7*7}" in payload or "<%= 7*7 %>" in payload:
            if "49" in record.response_body and payload not in record.response_body:
                self._add_finding(
                    severity="CRITICAL",
                    title=f"Template Injection (SSTI): {ep_info['path']}",
                    description=(
                        f"Template expression evaluated server-side. "
                        f"Expression '7*7' produced '49' in response."
                    ),
                    endpoint=ep_info["path"],
                    method=ep_info["method"],
                    evidence={"payload": payload[:200], "evaluated_result": "49"},
                    remediation="Never render user input through template engines. Use sandboxed templates.",
                    cwe_id="CWE-1336",
                )
                return True

        # Check if template syntax is reflected (less severe but informative)
        if "{{config}}" in payload and ("SECRET" in record.response_body.upper()
                                         or "DEBUG" in record.response_body.upper()):
            self._add_finding(
                severity="CRITICAL",
                title=f"Template Injection - Config Exposed: {ep_info['path']}",
                description="Template injection exposed server configuration.",
                endpoint=ep_info["path"],
                method=ep_info["method"],
                evidence={"payload": payload, "response_snippet": record.response_body[:300]},
                cwe_id="CWE-1336",
            )
            return True
        return None

    # ------------------------------------------------------------------
    # SSRF Fuzzing
    # ------------------------------------------------------------------

    def _fuzz_ssrf(self, ep_info, baseline):
        """Test for Server-Side Request Forgery."""
        log.info(f"Fuzzing SSRF on {ep_info['method']} {ep_info['path']}")

        # SSRF payloads target URL-accepting parameters
        url_params = [p for p in ep_info.get("query_params", [])
                      if any(kw in p.lower() for kw in
                             ["url", "link", "href", "src", "redirect",
                              "callback", "next", "target", "uri", "path",
                              "file", "load", "fetch", "proxy", "page"])]

        url_body_fields = [f for f in ep_info.get("body_fields", [])
                          if any(kw in f.lower() for kw in
                                 ["url", "link", "href", "src", "redirect",
                                  "callback", "webhook", "target", "uri"])]

        if not url_params and not url_body_fields:
            # Still try common params
            url_params = ["url", "link", "redirect", "callback"]

        for payload in SSRF_PAYLOADS[:self.max_payloads]:
            for param in url_params:
                record = self.client.request(
                    method=ep_info["method"],
                    path=ep_info["path"],
                    params={param: payload},
                )
                if record and self._check_ssrf_response(record, payload, ep_info):
                    return

            for field in url_body_fields:
                record = self.client.request(
                    method=ep_info["method"],
                    path=ep_info["path"],
                    json_body={field: payload},
                )
                if record and self._check_ssrf_response(record, payload, ep_info):
                    return

    def _check_ssrf_response(self, record, payload, ep_info):
        """Check if SSRF payload was followed server-side."""
        ssrf_indicators = [
            r'(ami-[a-f0-9]+|instance-id)',      # AWS metadata
            r'(compute\.googleapis)',              # GCP metadata
            r'(metadata\.azure)',                  # Azure metadata
            r'(root:|daemon:)',                    # file:// read
            r'(Connection refused|Connection timed out)',  # Internal network hit
        ]

        for pattern in ssrf_indicators:
            if re.search(pattern, record.response_body, re.IGNORECASE):
                self._add_finding(
                    severity="CRITICAL",
                    title=f"SSRF: {ep_info['path']}",
                    description=(
                        f"Server-side request forgery detected. "
                        f"Payload: {payload[:80]}. Server made internal request."
                    ),
                    endpoint=ep_info["path"],
                    method=ep_info["method"],
                    evidence={
                        "payload": payload[:200],
                        "response_snippet": record.response_body[:300],
                        "matched_pattern": pattern,
                    },
                    remediation=(
                        "Validate and allowlist URLs. Block internal IPs and metadata "
                        "endpoints. Use network-level controls."
                    ),
                    cwe_id="CWE-918",
                    owasp="API8:2023 Security Misconfiguration",
                )
                return True

        # Also check for response that looks like it fetched the URL
        if record.status_code == 200 and payload.startswith("http"):
            # If response body is significantly different from baseline
            # and contains content that looks like fetched HTML/data
            if len(record.response_body) > 500 and "<html" in record.response_body.lower():
                self._add_finding(
                    severity="HIGH",
                    title=f"Possible SSRF: {ep_info['path']}",
                    description=(
                        f"Server may have fetched URL content. "
                        f"Payload: {payload[:80]}. Response contains HTML."
                    ),
                    endpoint=ep_info["path"],
                    evidence={"payload": payload[:200]},
                    cwe_id="CWE-918",
                )
                return True
        return False

    # ------------------------------------------------------------------
    # Type Confusion & Boundary Value Fuzzing
    # ------------------------------------------------------------------

    def _fuzz_type_confusion(self, ep_info, baseline):
        if ep_info["method"] not in ("POST", "PUT", "PATCH"):
            return

        log.info(f"Fuzzing type confusion on {ep_info['method']} {ep_info['path']}")
        fields = ep_info.get("body_fields", ["username", "id", "email", "name"])
        if not fields:
            fields = ["username", "id", "email", "name"]

        for field_name in fields[:3]:
            for payload in TYPE_CONFUSION_PAYLOADS[:10]:
                body = {field_name: payload}
                record = self.client.request(
                    method=ep_info["method"],
                    path=ep_info["path"],
                    json_body=body,
                )
                if not record:
                    continue

                if record.status_code == 500:
                    self._add_finding(
                        severity="MEDIUM",
                        title=f"Type Confusion Error: {ep_info['path']}",
                        description=(
                            f"Server returned 500 when '{field_name}' "
                            f"set to {type(payload).__name__}: {payload}"
                        ),
                        endpoint=ep_info["path"],
                        method=ep_info["method"],
                        evidence={
                            "field": field_name,
                            "payload_type": type(payload).__name__,
                            "payload": str(payload)[:100],
                        },
                        remediation="Validate input types. Return 400 for invalid types.",
                        cwe_id="CWE-843",
                    )
                    break

    def _fuzz_boundary_values(self, ep_info, baseline):
        log.info(f"Fuzzing boundary values on {ep_info['method']} {ep_info['path']}")

        for payload in BOUNDARY_VALUE_PAYLOADS[:self.max_payloads]:
            records = self._send_payload(ep_info, payload)
            for record in records:
                if not record:
                    continue

                if record.status_code == 500:
                    fp = ResponseFingerprint.from_record(record)
                    disclosures = detect_error_disclosure(fp) if fp else []

                    severity = "MEDIUM" if disclosures else "LOW"
                    self._add_finding(
                        severity=severity,
                        title=f"Unhandled Input: {ep_info['path']}",
                        description=(
                            f"Server returned 500 with input: {repr(payload)[:60]}. "
                            f"{'Error disclosure detected.' if disclosures else 'Missing input validation.'}"
                        ),
                        endpoint=ep_info["path"],
                        evidence={
                            "payload": repr(payload)[:100],
                            "status_code": 500,
                            "disclosures": [d["type"] for d in disclosures],
                        },
                        remediation="Implement comprehensive input validation.",
                        cwe_id="CWE-20",
                    )
                    break

    # ------------------------------------------------------------------
    # Content-Type Confusion
    # ------------------------------------------------------------------

    def _test_content_type_confusion(self):
        """
        Test if endpoints accept unexpected Content-Types, which may
        bypass WAF or input validation.
        """
        log.info("Testing Content-Type confusion...")

        # Pick first POST endpoint
        post_endpoints = [
            ep for ep in self.endpoints
            if (ep.method if hasattr(ep, "method") else ep.get("method", "")) == "POST"
        ]
        if not post_endpoints:
            return

        ep = post_endpoints[0]
        path = ep.path if hasattr(ep, "path") else ep.get("path", "")

        content_types = [
            ("application/xml", '<?xml version="1.0"?><root><username>admin</username></root>'),
            ("text/plain", "username=admin&password=admin"),
            ("application/x-www-form-urlencoded", "username=admin&password=admin"),
            ("multipart/form-data; boundary=----", "------\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nadmin\r\n------\r\n"),
        ]

        # Baseline with JSON
        baseline_record = self.client.request(
            method="POST", path=path,
            json_body={"username": "admin", "password": "admin"},
        )
        if not baseline_record:
            return
        baseline_fp = ResponseFingerprint.from_record(baseline_record)

        for ct, body in content_types:
            record = self.client.request(
                method="POST", path=path,
                headers={"Content-Type": ct},
                raw_body=body,
            )
            if not record:
                continue

            if record.status_code in (200, 201):
                fp = ResponseFingerprint.from_record(record)
                comp = compare_responses(baseline_fp, fp) if baseline_fp and fp else None

                self._add_finding(
                    severity="MEDIUM",
                    title=f"Content-Type Confusion: {path}",
                    description=(
                        f"Endpoint accepted Content-Type: {ct} "
                        f"(HTTP {record.status_code}). May bypass input validation."
                    ),
                    endpoint=path,
                    method="POST",
                    evidence={
                        "content_type": ct,
                        "status_code": record.status_code,
                        "same_as_json": comp.same_body if comp else "N/A",
                    },
                    remediation="Enforce expected Content-Type. Reject unexpected formats.",
                    cwe_id="CWE-436",
                )

    # ------------------------------------------------------------------
    # Payload Delivery
    # ------------------------------------------------------------------

    def _send_payload(self, ep_info: dict, payload) -> list:
        """Send a payload to all input locations of an endpoint."""
        records = []

        for param in ep_info.get("query_params", []):
            record = self.client.request(
                method=ep_info["method"],
                path=ep_info["path"],
                params={param: str(payload) if payload is not None else ""},
            )
            records.append(record)

        if ep_info["method"] in ("POST", "PUT", "PATCH"):
            fields = ep_info.get("body_fields", [])
            if fields:
                for field_name in fields[:3]:
                    body = {field_name: payload}
                    record = self.client.request(
                        method=ep_info["method"],
                        path=ep_info["path"],
                        json_body=body,
                    )
                    records.append(record)
            else:
                record = self.client.request(
                    method=ep_info["method"],
                    path=ep_info["path"],
                    json_body={"input": str(payload) if payload is not None else ""},
                )
                records.append(record)

        return records

    # ------------------------------------------------------------------
    # Findings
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
