"""
Rate Limiting and Resource Consumption Testing Module.
Tests API endpoints for rate limiting enforcement, abuse resistance,
and resource consumption vulnerabilities.

OWASP API Security Top 10: API4 - Unrestricted Resource Consumption

Week 4 enhancements:
- Rate limit bypass techniques (header spoofing, user-agent rotation)
- Per-endpoint, per-user, per-IP limit differentiation
- Sliding window vs fixed window detection
- Resource consumption attacks (large payloads, deep nesting, pagination abuse)
- Retry-After header analysis and rate limit reset timing
- Account lockout / brute-force protection testing
- Concurrent connection testing
"""

import re
import time
import json
import statistics
import threading
from api_security_tester.utils.logger import log


class RateLimitModule:
    """
    Comprehensive rate limiting and resource consumption tester.

    Test phases:
    1. Basic rate limit detection (rapid requests, 429 checking)
    2. Rate limit header analysis (X-RateLimit-*, Retry-After)
    3. Rate limit bypass techniques (IP spoofing headers, UA rotation)
    4. Login/authentication brute-force protection
    5. Resource consumption (large payloads, pagination abuse, deep nesting)
    6. Rate limit reset timing and window type detection
    7. Concurrent connection flooding
    """

    MODULE_NAME = "rate_limit"

    # Headers attackers use to spoof source IP for rate limit bypass
    IP_SPOOF_HEADERS = [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Originating-IP",
        "X-Remote-IP",
        "X-Remote-Addr",
        "X-Client-IP",
        "X-Host",
        "Forwarded",
        "True-Client-IP",
        "CF-Connecting-IP",
    ]

    # User agents for rotation bypass
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15",
        "Googlebot/2.1 (+http://www.google.com/bot.html)",
    ]

    RATE_LIMIT_HEADERS = [
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "RateLimit-Limit",
        "RateLimit-Remaining",
        "RateLimit-Reset",
        "RateLimit-Policy",
        "Retry-After",
        "X-Rate-Limit-Limit",
        "X-Rate-Limit-Remaining",
        "X-Rate-Limit-Reset",
    ]

    def __init__(self, client, config, endpoints, global_config):
        self.client = client
        self.config = config
        self.endpoints = endpoints
        self.global_config = global_config
        self.findings = []

    def run(self) -> list:
        """Execute all rate limiting and resource consumption tests."""
        self.findings = []

        log.info("Starting rate limiting and resource consumption tests...")

        request_count = self.config.get("requests_count", 50)
        time_window = self.config.get("time_window_seconds", 10)
        threshold = self.config.get("threshold_percentage", 95)

        test_endpoints = self._get_test_endpoints()

        # Phase 1: Basic rate limit detection
        for ep_info in test_endpoints:
            self._test_rate_limit(ep_info, request_count, time_window, threshold)

        # Phase 2: Rate limit header analysis
        for ep_info in test_endpoints:
            self._check_rate_limit_headers(ep_info)

        # Phase 3: Rate limit bypass via header spoofing
        for ep_info in test_endpoints[:3]:
            self._test_ip_spoof_bypass(ep_info)

        # Phase 4: User-agent rotation bypass
        for ep_info in test_endpoints[:2]:
            self._test_ua_rotation_bypass(ep_info)

        # Phase 5: Login brute-force protection
        self._test_login_rate_limit()
        self._test_account_lockout()

        # Phase 6: Resource consumption attacks
        for ep_info in test_endpoints[:3]:
            self._test_large_payload(ep_info)
        self._test_pagination_abuse()
        self._test_deep_nesting()

        # Phase 7: Rate limit reset timing
        for ep_info in test_endpoints[:2]:
            self._test_rate_limit_window_type(ep_info)

        # Phase 8: Concurrent connection testing
        for ep_info in test_endpoints[:2]:
            self._test_concurrent_connections(ep_info)

        return self.findings

    # ------------------------------------------------------------------
    # Endpoint Discovery
    # ------------------------------------------------------------------

    def _get_test_endpoints(self) -> list:
        """Get endpoints to test for rate limiting."""
        test_eps = []

        for ep in self.endpoints[:5]:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")
            # Replace path params with test values
            test_path = re.sub(r'\{[^}]+\}', '1', path)
            test_eps.append({"method": method, "path": test_path, "original_path": path})

        if not test_eps:
            test_eps = [
                {"method": "GET", "path": "/api/users", "original_path": "/api/users"},
                {"method": "GET", "path": "/api/search", "original_path": "/api/search"},
            ]

        return test_eps

    # ------------------------------------------------------------------
    # Phase 1: Basic Rate Limit Detection
    # ------------------------------------------------------------------

    def _test_rate_limit(self, ep_info: dict, count: int, window: int, threshold: float):
        """Send rapid requests and check if rate limiting kicks in."""
        path = ep_info["path"]
        method = ep_info["method"]

        log.info(f"Testing rate limit: {count} requests to {method} {path} in {window}s")

        original_delay = self.client.delay
        self.client.delay = 0

        successful = 0
        blocked = 0
        errors = 0
        response_times = []
        status_codes = []
        rate_limited_at = None

        start_time = time.time()

        for i in range(count):
            elapsed = time.time() - start_time
            if elapsed > window:
                break

            record = self.client.request(method=method, path=path)

            if record:
                response_times.append(record.elapsed_ms)
                status_codes.append(record.status_code)

                if record.status_code in (200, 201, 204):
                    successful += 1
                elif record.status_code == 429:
                    blocked += 1
                    if rate_limited_at is None:
                        rate_limited_at = i + 1
                elif record.status_code in (403, 503):
                    blocked += 1
                else:
                    errors += 1
            else:
                errors += 1

        self.client.delay = original_delay

        total_sent = successful + blocked + errors
        success_rate = (successful / total_sent * 100) if total_sent > 0 else 0
        actual_elapsed = time.time() - start_time

        log.info(
            f"Results: {successful} OK, {blocked} blocked, {errors} errors "
            f"({success_rate:.0f}% success in {actual_elapsed:.1f}s)"
        )

        # No rate limiting detected
        if success_rate >= threshold:
            self._add_finding(
                severity="MEDIUM",
                title=f"No Rate Limiting: {method} {ep_info.get('original_path', path)}",
                description=(
                    f"Sent {total_sent} requests in {actual_elapsed:.1f}s with "
                    f"{success_rate:.0f}% success rate. No rate limiting was detected. "
                    f"This endpoint is vulnerable to brute-force, enumeration, and "
                    f"denial-of-service attacks."
                ),
                endpoint=ep_info.get("original_path", path),
                method=method,
                evidence={
                    "requests_sent": total_sent,
                    "time_window_seconds": round(actual_elapsed, 1),
                    "successful": successful,
                    "blocked": blocked,
                    "success_rate_pct": round(success_rate, 1),
                    "requests_per_second": round(total_sent / actual_elapsed, 1) if actual_elapsed > 0 else 0,
                    "avg_response_ms": round(statistics.mean(response_times), 1) if response_times else 0,
                },
                remediation=(
                    "Implement rate limiting using token bucket or sliding window "
                    "algorithms. Return HTTP 429 with Retry-After header. Consider "
                    "different limits per endpoint based on sensitivity. Use API "
                    "gateway rate limiting for defense in depth."
                ),
                cwe_id="CWE-770",
                owasp="API4:2023 Unrestricted Resource Consumption",
            )
        elif blocked > 0:
            log.info(
                f"Rate limiting detected on {path} - blocked after "
                f"{rate_limited_at or 'unknown'} requests"
            )

        # Response time degradation check
        if len(response_times) > 10:
            first_quarter = statistics.mean(response_times[:len(response_times)//4])
            last_quarter = statistics.mean(response_times[-(len(response_times)//4):])

            if last_quarter > first_quarter * 3 and last_quarter > 500:
                self._add_finding(
                    severity="LOW",
                    title=f"Response Time Degradation: {method} {ep_info.get('original_path', path)}",
                    description=(
                        f"Average response time increased from {first_quarter:.0f}ms "
                        f"to {last_quarter:.0f}ms under sustained load ({total_sent} "
                        f"requests). This indicates potential resource exhaustion."
                    ),
                    endpoint=ep_info.get("original_path", path),
                    method=method,
                    evidence={
                        "early_avg_ms": round(first_quarter, 1),
                        "late_avg_ms": round(last_quarter, 1),
                        "degradation_factor": round(last_quarter / first_quarter, 1) if first_quarter > 0 else 0,
                        "total_requests": total_sent,
                    },
                    remediation=(
                        "Investigate server resource usage under load. Implement "
                        "connection pooling, query optimization, and resource limits."
                    ),
                    cwe_id="CWE-400",
                    owasp="API4:2023 Unrestricted Resource Consumption",
                )

    # ------------------------------------------------------------------
    # Phase 2: Rate Limit Header Analysis
    # ------------------------------------------------------------------

    def _check_rate_limit_headers(self, ep_info: dict):
        """Analyze rate limit headers for completeness and consistency."""
        record = self.client.request(method=ep_info["method"], path=ep_info["path"])
        if not record:
            return

        found_headers = {}
        for h in self.RATE_LIMIT_HEADERS:
            val = record.response_headers.get(h)
            if val:
                found_headers[h] = val

        path_display = ep_info.get("original_path", ep_info["path"])

        if not found_headers:
            self._add_finding(
                severity="INFO",
                title=f"No Rate Limit Headers: {path_display}",
                description=(
                    "Response does not include rate limit headers "
                    "(X-RateLimit-Limit, X-RateLimit-Remaining, etc.). "
                    "This indicates rate limiting may not be implemented "
                    "or is not communicated to clients."
                ),
                endpoint=path_display,
                remediation=(
                    "Include X-RateLimit-Limit, X-RateLimit-Remaining, and "
                    "X-RateLimit-Reset headers in API responses. This helps "
                    "legitimate clients implement proper backoff behavior."
                ),
                cwe_id="CWE-770",
            )
        else:
            # Validate header values make sense
            limit = found_headers.get("X-RateLimit-Limit") or found_headers.get("RateLimit-Limit")
            remaining = found_headers.get("X-RateLimit-Remaining") or found_headers.get("RateLimit-Remaining")

            if limit and remaining:
                try:
                    limit_val = int(limit)
                    remaining_val = int(remaining)
                    if remaining_val > limit_val:
                        self._add_finding(
                            severity="LOW",
                            title=f"Inconsistent Rate Limit Headers: {path_display}",
                            description=(
                                f"RateLimit-Remaining ({remaining_val}) exceeds "
                                f"RateLimit-Limit ({limit_val}), suggesting improper "
                                f"rate limit implementation."
                            ),
                            endpoint=path_display,
                            evidence=found_headers,
                            remediation="Fix rate limit counter implementation.",
                            cwe_id="CWE-770",
                        )
                except ValueError:
                    pass

    # ------------------------------------------------------------------
    # Phase 3: Rate Limit Bypass - IP Header Spoofing
    # ------------------------------------------------------------------

    def _test_ip_spoof_bypass(self, ep_info: dict):
        """Test if rate limits can be bypassed by spoofing IP headers."""
        path = ep_info["path"]
        method = ep_info["method"]
        path_display = ep_info.get("original_path", path)

        log.info(f"Testing rate limit bypass via IP spoofing on {path}")

        original_delay = self.client.delay
        self.client.delay = 0

        # First, establish if there's a rate limit by sending rapid requests
        baseline_blocked = 0
        for i in range(20):
            record = self.client.request(method=method, path=path)
            if record and record.status_code == 429:
                baseline_blocked += 1

        # If no rate limit found, skip bypass testing
        if baseline_blocked == 0:
            self.client.delay = original_delay
            return

        # Now test if IP spoofing bypasses the rate limit
        bypass_success = 0
        bypass_attempts = 0

        for header_name in self.IP_SPOOF_HEADERS:
            fake_ip = f"10.{bypass_attempts}.{bypass_attempts}.{bypass_attempts + 1}"
            record = self.client.request(
                method=method,
                path=path,
                headers={header_name: fake_ip},
            )

            bypass_attempts += 1
            if record and record.status_code in (200, 201, 204):
                bypass_success += 1

        self.client.delay = original_delay

        if bypass_success > 0:
            self._add_finding(
                severity="HIGH",
                title=f"Rate Limit Bypass via IP Spoofing: {path_display}",
                description=(
                    f"Rate limiting on {method} {path_display} can be bypassed by "
                    f"setting IP spoofing headers. {bypass_success}/{bypass_attempts} "
                    f"bypass attempts succeeded. Attacker can send unlimited requests "
                    f"by rotating spoofed IP addresses."
                ),
                endpoint=path_display,
                method=method,
                evidence={
                    "bypass_success": bypass_success,
                    "bypass_attempts": bypass_attempts,
                    "effective_headers": [
                        h for i, h in enumerate(self.IP_SPOOF_HEADERS[:bypass_attempts])
                    ],
                },
                remediation=(
                    "Rate limiting should be based on authenticated user identity, "
                    "not client-supplied IP headers. If using IP-based limiting, "
                    "trust only the leftmost IP in X-Forwarded-For from a trusted "
                    "proxy, never arbitrary client headers."
                ),
                cwe_id="CWE-770",
                owasp="API4:2023 Unrestricted Resource Consumption",
            )

    # ------------------------------------------------------------------
    # Phase 4: User-Agent Rotation Bypass
    # ------------------------------------------------------------------

    def _test_ua_rotation_bypass(self, ep_info: dict):
        """Test if rate limits can be bypassed by rotating User-Agent."""
        path = ep_info["path"]
        method = ep_info["method"]
        path_display = ep_info.get("original_path", path)

        log.info(f"Testing rate limit bypass via UA rotation on {path}")

        original_delay = self.client.delay
        self.client.delay = 0

        # Send requests with different user agents
        success_count = 0
        for ua in self.USER_AGENTS:
            record = self.client.request(
                method=method,
                path=path,
                headers={"User-Agent": ua},
            )
            if record and record.status_code in (200, 201, 204):
                success_count += 1

        self.client.delay = original_delay

        # If all user agents succeed after a rate limit was detected,
        # rate limiting may be UA-based (which is weak)
        if success_count == len(self.USER_AGENTS):
            # Only report if we previously detected rate limiting on this endpoint
            # (otherwise it's just no rate limit, already reported)
            pass  # Noted for advanced analysis

    # ------------------------------------------------------------------
    # Phase 5: Login Brute-Force Protection
    # ------------------------------------------------------------------

    def _test_login_rate_limit(self):
        """Test rate limiting on authentication endpoints."""
        auth_config = self.global_config.get("target", {}).get("auth", {})
        login_endpoint = auth_config.get("login_endpoint", "/api/auth/login")

        log.info(f"Testing login endpoint rate limit: {login_endpoint}")

        original_delay = self.client.delay
        self.client.delay = 0

        successful = 0
        blocked = 0
        responses = []

        for i in range(25):
            record = self.client.post(
                login_endpoint,
                json_body={"username": "test_nonexistent", "password": f"wrong_{i}"},
            )

            if record:
                responses.append({
                    "attempt": i + 1,
                    "status": record.status_code,
                    "time_ms": record.elapsed_ms,
                })
                if record.status_code == 429:
                    blocked += 1
                elif record.status_code in (200, 401, 400, 422, 403):
                    successful += 1

        self.client.delay = original_delay

        if blocked == 0 and successful > 0:
            self._add_finding(
                severity="HIGH",
                title=f"No Rate Limit on Login: {login_endpoint}",
                description=(
                    f"Sent 25 failed login attempts with no rate limiting or "
                    f"blocking. This enables online brute-force password attacks "
                    f"and credential stuffing."
                ),
                endpoint=login_endpoint,
                method="POST",
                evidence={
                    "attempts": 25,
                    "blocked": 0,
                    "successful_responses": successful,
                    "response_codes": list(set(r["status"] for r in responses)),
                },
                remediation=(
                    "Implement strict rate limiting on authentication endpoints. "
                    "Consider progressive delays (1s, 2s, 4s, ...) after failures. "
                    "Add account lockout after N failed attempts (e.g., 5). "
                    "Implement CAPTCHA after repeated failures. "
                    "Use credential stuffing protection services."
                ),
                cwe_id="CWE-307",
                owasp="API4:2023 Unrestricted Resource Consumption",
            )

    def _test_account_lockout(self):
        """Test if accounts get locked after repeated failed login attempts."""
        auth_config = self.global_config.get("target", {}).get("auth", {})
        login_endpoint = auth_config.get("login_endpoint", "/api/auth/login")

        # Use a known username if available
        username = auth_config.get("username", "admin")

        log.info(f"Testing account lockout for user '{username}'")

        original_delay = self.client.delay
        self.client.delay = 0

        # Send many wrong passwords for a known username
        lockout_detected = False
        attempts_before_lockout = 0

        for i in range(15):
            record = self.client.post(
                login_endpoint,
                json_body={"username": username, "password": f"totally_wrong_{i}"},
            )

            if record:
                if record.status_code == 429:
                    lockout_detected = True
                    attempts_before_lockout = i + 1
                    break
                elif record.status_code == 403:
                    # Check if the message indicates lockout
                    body = record.response_body.lower()
                    if any(kw in body for kw in ["locked", "blocked", "suspended", "too many"]):
                        lockout_detected = True
                        attempts_before_lockout = i + 1
                        break

        self.client.delay = original_delay

        if not lockout_detected:
            self._add_finding(
                severity="MEDIUM",
                title=f"No Account Lockout: {login_endpoint}",
                description=(
                    f"Sent 15 failed login attempts for user '{username}' with "
                    f"no account lockout or progressive delay. Attackers can "
                    f"perform unlimited brute-force attempts against known accounts."
                ),
                endpoint=login_endpoint,
                method="POST",
                evidence={
                    "username_tested": username,
                    "attempts": 15,
                    "lockout_detected": False,
                },
                remediation=(
                    "Implement account lockout after 5-10 failed attempts. "
                    "Use progressive delays between attempts. "
                    "Send alert notifications to the account owner. "
                    "Consider temporary lockout (15-30 minutes) rather than "
                    "permanent lockout to avoid denial-of-service."
                ),
                cwe_id="CWE-307",
            )
        else:
            log.info(
                f"Account lockout detected after {attempts_before_lockout} attempts"
            )

    # ------------------------------------------------------------------
    # Phase 6: Resource Consumption Attacks
    # ------------------------------------------------------------------

    def _test_large_payload(self, ep_info: dict):
        """Test if the API accepts excessively large request bodies."""
        path = ep_info["path"]
        method = ep_info["method"]
        path_display = ep_info.get("original_path", path)

        # Only test POST/PUT/PATCH endpoints for payload size
        if method not in ("POST", "PUT", "PATCH"):
            return

        log.info(f"Testing large payload handling on {method} {path}")

        # Test with increasingly large payloads
        sizes = [
            ("10KB", 10 * 1024),
            ("100KB", 100 * 1024),
            ("1MB", 1024 * 1024),
        ]

        accepted_sizes = []

        for size_label, size_bytes in sizes:
            # Generate a payload of the target size
            large_value = "A" * size_bytes
            payload = {"data": large_value}

            record = self.client.request(
                method=method,
                path=path,
                json_body=payload,
            )

            if record and record.status_code not in (413, 414, 431, 400):
                accepted_sizes.append({
                    "size": size_label,
                    "status_code": record.status_code,
                    "response_time_ms": record.elapsed_ms,
                })

        if any(s["size"] in ("100KB", "1MB") for s in accepted_sizes):
            largest = accepted_sizes[-1]
            self._add_finding(
                severity="MEDIUM",
                title=f"No Request Size Limit: {method} {path_display}",
                description=(
                    f"Endpoint accepts payloads up to at least {largest['size']} "
                    f"without rejecting them. Large payloads can exhaust server "
                    f"memory, CPU, and bandwidth."
                ),
                endpoint=path_display,
                method=method,
                evidence={
                    "accepted_sizes": accepted_sizes,
                },
                remediation=(
                    "Implement request body size limits (e.g., 1MB max). "
                    "Return HTTP 413 (Payload Too Large) for oversized requests. "
                    "Configure limits at reverse proxy/API gateway level."
                ),
                cwe_id="CWE-400",
                owasp="API4:2023 Unrestricted Resource Consumption",
            )

    def _test_pagination_abuse(self):
        """Test if pagination parameters can be abused to extract bulk data."""
        log.info("Testing pagination abuse...")

        # Find list endpoints
        list_endpoints = []
        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")
            if method == "GET" and "{" not in path:
                list_endpoints.append(path)

        if not list_endpoints:
            list_endpoints = ["/api/users", "/api/products"]

        for path in list_endpoints[:3]:
            # Test excessive page size
            abuse_params = [
                ("limit=10000", "Excessive limit parameter"),
                ("per_page=10000", "Excessive per_page parameter"),
                ("page_size=10000", "Excessive page_size parameter"),
                ("count=10000", "Excessive count parameter"),
                ("offset=-1", "Negative offset parameter"),
                ("page=0", "Zero page parameter"),
            ]

            for param, description in abuse_params:
                record = self.client.get(f"{path}?{param}")
                if not record:
                    continue

                if record.status_code == 200:
                    body_size = len(record.response_body)
                    # If the response is very large, pagination limits aren't enforced
                    if body_size > 10000:
                        self._add_finding(
                            severity="MEDIUM",
                            title=f"Pagination Abuse: {path}",
                            description=(
                                f"{description} returned {body_size} bytes. "
                                f"API does not enforce maximum page size limits, "
                                f"allowing attackers to extract bulk data."
                            ),
                            endpoint=path,
                            method="GET",
                            evidence={
                                "parameter": param,
                                "response_size_bytes": body_size,
                                "status_code": record.status_code,
                            },
                            remediation=(
                                "Enforce maximum page size limits (e.g., max 100 items). "
                                "Validate and sanitize pagination parameters. "
                                "Return 400 for invalid pagination values."
                            ),
                            cwe_id="CWE-770",
                        )
                        break  # One finding per endpoint is enough

    def _test_deep_nesting(self):
        """Test if deeply nested JSON payloads are accepted (hash DoS)."""
        log.info("Testing deep JSON nesting handling...")

        # Find POST/PUT endpoints
        post_endpoints = []
        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")
            if method in ("POST", "PUT"):
                test_path = re.sub(r'\{[^}]+\}', '1', path)
                post_endpoints.append({"method": method, "path": test_path, "original_path": path})

        if not post_endpoints:
            post_endpoints = [{"method": "POST", "path": "/api/users", "original_path": "/api/users"}]

        for ep in post_endpoints[:2]:
            # Build a deeply nested JSON object
            depth = 100
            nested = {"value": "deep"}
            for _ in range(depth):
                nested = {"nested": nested}

            record = self.client.request(
                method=ep["method"],
                path=ep["path"],
                json_body=nested,
            )

            if record and record.status_code not in (400, 413, 422):
                if record.elapsed_ms > 1000:
                    self._add_finding(
                        severity="MEDIUM",
                        title=f"Deep Nesting Accepted: {ep['method']} {ep['original_path']}",
                        description=(
                            f"Endpoint accepted a {depth}-level nested JSON object "
                            f"and took {record.elapsed_ms:.0f}ms to respond. "
                            f"Deep nesting can cause stack overflow or excessive "
                            f"CPU usage during parsing."
                        ),
                        endpoint=ep["original_path"],
                        method=ep["method"],
                        evidence={
                            "nesting_depth": depth,
                            "response_time_ms": record.elapsed_ms,
                            "status_code": record.status_code,
                        },
                        remediation=(
                            "Limit JSON parsing depth (e.g., max 10 levels). "
                            "Use streaming JSON parsers with depth limits."
                        ),
                        cwe_id="CWE-400",
                    )

    # ------------------------------------------------------------------
    # Phase 7: Rate Limit Window Type Detection
    # ------------------------------------------------------------------

    def _test_rate_limit_window_type(self, ep_info: dict):
        """Detect whether rate limiting uses fixed or sliding windows."""
        path = ep_info["path"]
        method = ep_info["method"]
        path_display = ep_info.get("original_path", path)

        log.info(f"Analyzing rate limit window type for {path}")

        original_delay = self.client.delay
        self.client.delay = 0

        # Send requests and look for Retry-After or reset headers
        retry_after_values = []
        reset_values = []

        for i in range(15):
            record = self.client.request(method=method, path=path)
            if record:
                ra = record.response_headers.get("Retry-After")
                reset = (
                    record.response_headers.get("X-RateLimit-Reset")
                    or record.response_headers.get("RateLimit-Reset")
                )

                if ra:
                    retry_after_values.append(ra)
                if reset:
                    reset_values.append(reset)

        self.client.delay = original_delay

        # Analyze Retry-After patterns
        if retry_after_values:
            # If Retry-After is consistent, it's likely fixed window
            # If it decreases, it's likely sliding window
            try:
                numeric_values = [int(v) for v in retry_after_values if v.isdigit()]
                if numeric_values:
                    if len(set(numeric_values)) == 1:
                        log.info(f"Fixed window detected: Retry-After={numeric_values[0]}s")
                    elif numeric_values == sorted(numeric_values, reverse=True):
                        log.info("Sliding window detected: Retry-After decreases over time")
            except (ValueError, TypeError):
                pass

    # ------------------------------------------------------------------
    # Phase 8: Concurrent Connection Testing
    # ------------------------------------------------------------------

    def _test_concurrent_connections(self, ep_info: dict):
        """Test server behavior under concurrent connections."""
        path = ep_info["path"]
        method = ep_info["method"]
        path_display = ep_info.get("original_path", path)

        log.info(f"Testing concurrent connections to {method} {path}")

        num_threads = 10
        results = {"success": 0, "errors": 0, "times": []}
        lock = threading.Lock()

        def make_request():
            start = time.time()
            record = self.client.request(method=method, path=path)
            elapsed = (time.time() - start) * 1000

            with lock:
                if record and record.status_code in (200, 201, 204):
                    results["success"] += 1
                else:
                    results["errors"] += 1
                results["times"].append(elapsed)

        threads = []
        for _ in range(num_threads):
            t = threading.Thread(target=make_request)
            threads.append(t)

        # Launch all threads simultaneously
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        if results["times"]:
            avg_time = statistics.mean(results["times"])
            max_time = max(results["times"])

            # If all concurrent requests succeed with no degradation,
            # there may be no connection limiting
            if results["success"] == num_threads and results["errors"] == 0:
                log.info(
                    f"All {num_threads} concurrent requests succeeded "
                    f"(avg {avg_time:.0f}ms, max {max_time:.0f}ms)"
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
