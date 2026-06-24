"""
Authentication Testing Module (Week 2 Enhanced).

Comprehensive auth testing covering:
- JWT manipulation attacks (none algo, signature bypass, algorithm confusion,
  kid injection, JWK injection, claim escalation, weak secret brute-force)
- Token replay attack detection (expired reuse, post-logout, cross-user)
- Missing authentication detection
- Broken authentication detection (default creds, credential enumeration,
  account lockout, auth response analysis)
- Session misuse simulation (fixation, concurrent sessions, cookie flags)

OWASP API Security Top 10: API2 - Broken Authentication
"""

import time
import json
from api_security_tester.utils.logger import log
from api_security_tester.utils.jwt_utils import (
    decode_jwt, forge_jwt_none_algorithm, forge_jwt_tampered_payload,
    forge_jwt_expired, forge_jwt_future, brute_force_jwt_secret,
    forge_jwt_with_secret, analyze_jwt,
    forge_jwt_algorithm_confusion, forge_jwt_kid_injection,
    forge_jwt_jwk_injection, forge_jwt_claim_escalation,
    get_token_age,
)
from api_security_tester.utils.payloads import WEAK_JWT_SECRETS


class AuthBypassModule:
    """
    Comprehensive authentication security testing module.

    Runs a suite of JWT, token replay, broken auth, and session
    misuse tests against target API endpoints.
    """

    MODULE_NAME = "auth_bypass"

    def __init__(self, client, config, endpoints, global_config):
        self.client = client
        self.config = config
        self.endpoints = endpoints
        self.global_config = global_config
        self.findings = []
        self.token = client.get_token()

    def run(self) -> list:
        """Execute all authentication tests."""
        self.findings = []

        if self.token:
            log.info(f"Testing with JWT token: {self.token[:50]}...")
            # --- JWT Attack Suite ---
            self._test_jwt_analysis()
            self._test_none_algorithm()
            self._test_payload_tampering()
            self._test_expired_token()
            self._test_weak_secret()
            # Week 2: Advanced JWT attacks
            self._test_algorithm_confusion()
            self._test_kid_injection()
            self._test_jwk_injection()
            self._test_claim_escalation()
            self._test_token_age()
            # Week 2: Token replay
            self._test_token_replay()
            self._test_refresh_token_abuse()
        else:
            log.warning("No JWT token available - skipping JWT-specific tests")

        # --- Auth endpoint tests ---
        self._test_missing_auth()
        self._test_auth_header_manipulation()
        # Week 2: Broken auth
        self._test_default_credentials()
        self._test_credential_enumeration()
        self._test_account_lockout()
        # Week 2: Session misuse
        self._test_session_fixation()
        self._test_concurrent_sessions()

        return self.findings

    # ==================================================================
    # JWT ATTACK SUITE (Week 1 original + Week 2 enhancements)
    # ==================================================================

    def _test_jwt_analysis(self):
        """Analyze the JWT token structure for weaknesses."""
        log.info("Analyzing JWT token structure...")
        analysis = analyze_jwt(self.token)

        if "error" in analysis:
            return

        for finding in analysis.get("findings", []):
            self._add_finding(
                severity=finding["severity"],
                title=f"JWT Analysis: {finding['issue']}",
                description=finding["issue"],
                evidence={"header": analysis["header"], "payload": analysis["payload"]},
                remediation="Review JWT configuration and ensure proper security settings.",
                cwe_id="CWE-287",
            )

    def _test_none_algorithm(self):
        """Test CVE-2015-9235: JWT 'none' algorithm bypass."""
        if not self.config.get("test_none_algorithm", True):
            return

        log.info("Testing JWT 'none' algorithm bypass...")
        forged_tokens = forge_jwt_none_algorithm(self.token)
        test_endpoints = self._get_protected_endpoints()

        for forged in forged_tokens:
            for ep in test_endpoints[:3]:
                original_token = self.client.get_token()
                self.client.set_token(forged["token"])

                record = self.client.request(
                    method=ep.get("method", getattr(ep, "method", "GET")),
                    path=ep.get("path", getattr(ep, "path", "/api/users")),
                )
                self.client.set_token(original_token)

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="CRITICAL",
                        title="JWT 'none' Algorithm Bypass Accepted",
                        description=(
                            f"Server accepted JWT with algorithm='{forged['technique']}'. "
                            f"Any user can forge tokens without the secret key."
                        ),
                        endpoint=ep.get("path", getattr(ep, "path", "")),
                        method=ep.get("method", getattr(ep, "method", "")),
                        evidence={
                            "forged_token": forged["token"][:80] + "...",
                            "technique": forged["technique"],
                            "response_code": record.status_code,
                        },
                        remediation=(
                            "Explicitly validate the JWT algorithm server-side. "
                            "Reject tokens with 'none' algorithm. Whitelist allowed algorithms."
                        ),
                        cwe_id="CWE-345",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break

    def _test_payload_tampering(self):
        """Test if server validates JWT signatures by tampering payload."""
        if not self.config.get("test_tampered", True):
            return

        log.info("Testing JWT payload tampering...")
        decoded = decode_jwt(self.token)
        if not decoded:
            return

        tamper_sets = [
            {"role": "admin"},
            {"admin": True},
            {"is_admin": True},
            {"user_id": 1},
            {"permissions": ["admin", "read", "write", "delete"]},
        ]

        test_endpoints = self._get_protected_endpoints()

        for mods in tamper_sets:
            forged = forge_jwt_tampered_payload(self.token, mods)
            if not forged:
                continue

            original_token = self.client.get_token()
            self.client.set_token(forged["token"])

            for ep in test_endpoints[:2]:
                record = self.client.request(
                    method=ep.get("method", getattr(ep, "method", "GET")),
                    path=ep.get("path", getattr(ep, "path", "/api/users")),
                )

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="CRITICAL",
                        title="JWT Signature Verification Bypass",
                        description=(
                            f"Server accepted JWT with tampered payload "
                            f"(modified: {list(mods.keys())}). Signature not validated."
                        ),
                        endpoint=ep.get("path", getattr(ep, "path", "")),
                        method=ep.get("method", getattr(ep, "method", "")),
                        evidence={"modifications": mods, "response_code": record.status_code},
                        remediation="Always verify JWT signatures before trusting the payload.",
                        cwe_id="CWE-345",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break

            self.client.set_token(original_token)

    def _test_expired_token(self):
        """Test if the server accepts expired JWT tokens."""
        if not self.config.get("test_expired", True):
            return

        log.info("Testing expired token acceptance...")
        forged = forge_jwt_expired(self.token)
        if not forged:
            return

        test_endpoints = self._get_protected_endpoints()
        original_token = self.client.get_token()
        self.client.set_token(forged["token"])

        for ep in test_endpoints[:2]:
            record = self.client.request(
                method=ep.get("method", getattr(ep, "method", "GET")),
                path=ep.get("path", getattr(ep, "path", "/api/users")),
            )

            if record and record.status_code in (200, 201):
                self._add_finding(
                    severity="HIGH",
                    title="Expired JWT Token Accepted",
                    description="Server accepted JWT with past expiration. Stolen tokens can be reused.",
                    endpoint=ep.get("path", getattr(ep, "path", "")),
                    evidence={"technique": "exp set to 1 hour ago", "response_code": record.status_code},
                    remediation="Validate the 'exp' claim. Reject tokens where exp < current_time.",
                    cwe_id="CWE-613",
                    owasp="API2:2023 Broken Authentication",
                )
                break

        self.client.set_token(original_token)

    def _test_weak_secret(self):
        """Brute-force the JWT signing secret."""
        log.info("Testing for weak JWT secret...")
        secrets = self.config.get("test_weak_secrets", WEAK_JWT_SECRETS)

        result = brute_force_jwt_secret(self.token, secrets)
        if result:
            self._add_finding(
                severity="CRITICAL",
                title=f"Weak JWT Secret: '{result['secret']}'",
                description=(
                    f"JWT signed with weak secret: '{result['secret']}'. "
                    f"Attacker can forge arbitrary tokens."
                ),
                evidence=result,
                remediation="Use a cryptographically random secret of at least 256 bits.",
                cwe_id="CWE-521",
                owasp="API2:2023 Broken Authentication",
            )

            admin_token = forge_jwt_with_secret(
                self.token, result["secret"],
                {"role": "admin", "is_admin": True}
            )
            if admin_token:
                log.critical(f"Forged admin token: {admin_token[:60]}...")

    # ------------------------------------------------------------------
    # Week 2: Advanced JWT Attacks
    # ------------------------------------------------------------------

    def _test_algorithm_confusion(self):
        """Test algorithm confusion attack (CVE-2016-10555)."""
        if not self.config.get("test_algorithm_confusion", True):
            return

        log.info("Testing JWT algorithm confusion attack...")
        forged_tokens = forge_jwt_algorithm_confusion(self.token)
        test_endpoints = self._get_protected_endpoints()

        for forged in forged_tokens[:6]:  # Limit tests
            for ep in test_endpoints[:2]:
                original_token = self.client.get_token()
                self.client.set_token(forged["token"])

                record = self.client.request(
                    method=ep.get("method", getattr(ep, "method", "GET")),
                    path=ep.get("path", getattr(ep, "path", "/api/users")),
                )
                self.client.set_token(original_token)

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="CRITICAL",
                        title=f"JWT Algorithm Confusion: {forged['technique']}",
                        description=(
                            f"Server accepted token with swapped algorithm. "
                            f"{forged['description']}"
                        ),
                        endpoint=ep.get("path", getattr(ep, "path", "")),
                        evidence={
                            "technique": forged["technique"],
                            "test_key": forged.get("test_key", ""),
                            "response_code": record.status_code,
                        },
                        remediation=(
                            "Enforce algorithm on server side. Never trust the alg header. "
                            "Use asymmetric algorithms (RS256/ES256) with proper key management."
                        ),
                        cwe_id="CWE-327",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break

    def _test_kid_injection(self):
        """Test Key ID (kid) header injection."""
        if not self.config.get("test_kid_injection", True):
            return

        log.info("Testing JWT kid header injection...")
        forged_tokens = forge_jwt_kid_injection(self.token)
        test_endpoints = self._get_protected_endpoints()

        for forged in forged_tokens:
            for ep in test_endpoints[:2]:
                original_token = self.client.get_token()
                self.client.set_token(forged["token"])

                record = self.client.request(
                    method=ep.get("method", getattr(ep, "method", "GET")),
                    path=ep.get("path", getattr(ep, "path", "/api/users")),
                )
                self.client.set_token(original_token)

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="CRITICAL",
                        title=f"JWT kid Injection: {forged['technique']}",
                        description=f"Server accepted token with injected kid. {forged['description']}",
                        endpoint=ep.get("path", getattr(ep, "path", "")),
                        evidence={
                            "kid_value": forged["kid_value"],
                            "response_code": record.status_code,
                        },
                        remediation=(
                            "Sanitize kid values. Never use kid in file path or SQL lookups. "
                            "Validate kid against a whitelist of known key identifiers."
                        ),
                        cwe_id="CWE-94",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break

    def _test_jwk_injection(self):
        """Test JWK/JKU header injection."""
        if not self.config.get("test_jwk_injection", True):
            return

        log.info("Testing JWT JWK/JKU header injection...")
        forged_tokens = forge_jwt_jwk_injection(self.token)
        test_endpoints = self._get_protected_endpoints()

        for forged in forged_tokens:
            for ep in test_endpoints[:2]:
                original_token = self.client.get_token()
                self.client.set_token(forged["token"])

                record = self.client.request(
                    method=ep.get("method", getattr(ep, "method", "GET")),
                    path=ep.get("path", getattr(ep, "path", "/api/users")),
                )
                self.client.set_token(original_token)

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="CRITICAL",
                        title=f"JWT Header Injection: {forged['technique']}",
                        description=forged["description"],
                        endpoint=ep.get("path", getattr(ep, "path", "")),
                        evidence={"technique": forged["technique"], "response_code": record.status_code},
                        remediation=(
                            "Never trust JWK/JKU headers from the token itself. "
                            "Use server-side key configuration only."
                        ),
                        cwe_id="CWE-345",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break

    def _test_claim_escalation(self):
        """Test systematic privilege escalation via JWT claim manipulation."""
        if not self.config.get("test_claim_escalation", True):
            return

        log.info("Testing JWT claim-based privilege escalation...")
        forged_tokens = forge_jwt_claim_escalation(self.token)
        test_endpoints = self._get_protected_endpoints()

        for forged in forged_tokens:
            for ep in test_endpoints[:2]:
                original_token = self.client.get_token()
                self.client.set_token(forged["token"])

                record = self.client.request(
                    method=ep.get("method", getattr(ep, "method", "GET")),
                    path=ep.get("path", getattr(ep, "path", "/api/users")),
                )
                self.client.set_token(original_token)

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="CRITICAL",
                        title=f"JWT Claim Escalation: {forged['technique']}",
                        description=(
                            f"Server accepted token with tampered claims: "
                            f"{forged['modifications']}. Signature not validated."
                        ),
                        endpoint=ep.get("path", getattr(ep, "path", "")),
                        evidence={
                            "technique": forged["technique"],
                            "modifications": forged["modifications"],
                            "response_code": record.status_code,
                        },
                        remediation=(
                            "Validate JWT signatures. Enforce role/permission "
                            "checks server-side, not from token claims alone."
                        ),
                        cwe_id="CWE-269",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break

    def _test_token_age(self):
        """Analyze token lifetime and timing security."""
        log.info("Analyzing token age and lifetime...")
        age_info = get_token_age(self.token)
        if not age_info:
            return

        lifetime = age_info.get("lifetime_seconds")
        if lifetime and lifetime > 86400:  # > 24 hours
            self._add_finding(
                severity="MEDIUM",
                title="Excessive Token Lifetime",
                description=(
                    f"JWT lifetime is {lifetime // 3600} hours. "
                    f"Long-lived tokens increase the window for token theft attacks."
                ),
                evidence=age_info,
                remediation="Use short-lived access tokens (15-60 min) with refresh token rotation.",
                cwe_id="CWE-613",
                owasp="API2:2023 Broken Authentication",
            )

        if "is_expired" in age_info and age_info["is_expired"]:
            self._add_finding(
                severity="INFO",
                title="Token Already Expired",
                description="The provided token has already expired.",
                evidence=age_info,
            )

    # ==================================================================
    # TOKEN REPLAY DETECTION (Week 2)
    # ==================================================================

    def _test_token_replay(self):
        """Test token replay attack scenarios."""
        if not self.config.get("test_token_replay", True):
            return

        log.info("Testing token replay attack scenarios...")

        # Test 1: Replay expired token (already covered by _test_expired_token,
        # but here we explicitly test the replay scenario)
        self._test_expired_token_replay()

        # Test 2: Post-logout token replay
        self._test_post_logout_replay()

    def _test_expired_token_replay(self):
        """Test if a token that should be expired is still accepted."""
        forged = forge_jwt_expired(self.token)
        if not forged:
            return

        original_token = self.client.get_token()
        self.client.set_token(forged["token"])

        record = self.client.request(method="GET", path="/api/users")
        self.client.set_token(original_token)

        if record and record.status_code in (200, 201):
            self._add_finding(
                severity="HIGH",
                title="Token Replay: Expired Token Accepted",
                description=(
                    "An expired token was replayed and accepted. "
                    "The server does not enforce token expiration."
                ),
                endpoint="/api/users",
                evidence={"response_code": record.status_code},
                remediation="Enforce exp claim validation. Implement token blacklisting.",
                cwe_id="CWE-294",
                owasp="API2:2023 Broken Authentication",
            )

    def _test_post_logout_replay(self):
        """Test if token remains valid after logout."""
        # Find logout endpoint
        logout_paths = ["/api/auth/logout", "/api/logout", "/auth/logout", "/logout"]
        base_url = self.global_config["target"]["base_url"]

        saved_token = self.client.get_token()

        for logout_path in logout_paths:
            # Try to logout
            record = self.client.request(method="POST", path=logout_path)
            if not record or record.status_code >= 500:
                continue

            if record.status_code in (200, 204, 302):
                log.info(f"Logout endpoint found: {logout_path}")

                # Now try to use the old token
                self.client.set_token(saved_token)
                replay_record = self.client.request(method="GET", path="/api/users")

                if replay_record and replay_record.status_code in (200, 201):
                    self._add_finding(
                        severity="HIGH",
                        title="Token Replay: Post-Logout Token Still Valid",
                        description=(
                            f"After calling {logout_path}, the previous token "
                            f"was replayed and still accepted. The server does not "
                            f"invalidate tokens on logout."
                        ),
                        endpoint=logout_path,
                        evidence={
                            "logout_status": record.status_code,
                            "replay_status": replay_record.status_code,
                        },
                        remediation=(
                            "Implement server-side token blacklisting on logout. "
                            "Use short-lived tokens with refresh token rotation."
                        ),
                        cwe_id="CWE-613",
                        owasp="API2:2023 Broken Authentication",
                    )

                # Re-authenticate to continue testing
                self.client.set_token(saved_token)
                break

    def _test_refresh_token_abuse(self):
        """Test refresh token endpoint for abuse patterns."""
        if not self.config.get("test_refresh_token", True):
            return

        log.info("Testing refresh token abuse patterns...")
        refresh_paths = ["/api/auth/refresh", "/api/token/refresh", "/auth/refresh"]

        for path in refresh_paths:
            # Test 1: Empty refresh token
            record = self.client.request(
                method="POST", path=path,
                json_body={"refresh_token": ""},
            )
            if record and record.status_code in (200, 201):
                try:
                    data = json.loads(record.response_body)
                    if data.get("token") or data.get("access_token"):
                        self._add_finding(
                            severity="CRITICAL",
                            title="Refresh Token Bypass: Empty Token Accepted",
                            description=f"Server issued new token with empty refresh_token at {path}.",
                            endpoint=path,
                            evidence={"response_code": record.status_code},
                            remediation="Validate refresh tokens server-side. Reject empty values.",
                            cwe_id="CWE-287",
                            owasp="API2:2023 Broken Authentication",
                        )
                except (json.JSONDecodeError, KeyError):
                    pass

            # Test 2: Invalid/garbage refresh token
            record = self.client.request(
                method="POST", path=path,
                json_body={"refresh_token": "invalid_garbage_token_12345"},
            )
            if record and record.status_code in (200, 201):
                try:
                    data = json.loads(record.response_body)
                    if data.get("token") or data.get("access_token"):
                        self._add_finding(
                            severity="CRITICAL",
                            title="Refresh Token Bypass: Invalid Token Accepted",
                            description=f"Server issued new token with garbage refresh_token at {path}.",
                            endpoint=path,
                            evidence={"response_code": record.status_code},
                            remediation="Validate refresh tokens against stored server-side values.",
                            cwe_id="CWE-287",
                            owasp="API2:2023 Broken Authentication",
                        )
                except (json.JSONDecodeError, KeyError):
                    pass

    # ==================================================================
    # MISSING AUTH & HEADER MANIPULATION (Week 1 original)
    # ==================================================================

    def _test_missing_auth(self):
        """Test if protected endpoints are accessible without authentication."""
        log.info("Testing for missing authentication...")

        test_paths = [
            ("GET", "/api/users"),
            ("GET", "/api/admin"),
            ("GET", "/api/admin/users"),
            ("GET", "/api/config"),
            ("GET", "/api/settings"),
            ("GET", "/api/debug"),
        ]

        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")
            test_paths.append((method, path))

        original_auth = self.client.session.headers.pop("Authorization", None)

        for method, path in test_paths[:15]:
            record = self.client.request(method=method, path=path)

            if record and record.status_code in (200, 201):
                self._add_finding(
                    severity="HIGH",
                    title=f"Missing Authentication: {method} {path}",
                    description=f"Endpoint {method} {path} returned {record.status_code} without authentication.",
                    endpoint=path,
                    method=method,
                    evidence={"response_code": record.status_code},
                    remediation="Ensure all sensitive endpoints require authentication.",
                    cwe_id="CWE-306",
                    owasp="API2:2023 Broken Authentication",
                )

        if original_auth:
            self.client.session.headers["Authorization"] = original_auth

    def _test_auth_header_manipulation(self):
        """Test authentication bypass via header manipulation."""
        log.info("Testing auth header manipulation...")

        bypass_headers = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Original-URL": "/admin"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"X-Forwarded-Host": "localhost"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Remote-Addr": "127.0.0.1"},
        ]

        original_auth = self.client.session.headers.pop("Authorization", None)
        test_paths = ["/api/admin", "/api/config", "/api/users"]

        for headers in bypass_headers:
            for path in test_paths:
                record = self.client.request(method="GET", path=path, headers=headers)

                if record and record.status_code in (200, 201):
                    self._add_finding(
                        severity="HIGH",
                        title=f"Auth Bypass via Header: {list(headers.keys())[0]}",
                        description=f"Server granted access using header: {headers}",
                        endpoint=path,
                        evidence={"headers": headers, "response_code": record.status_code},
                        remediation="Do not trust client-supplied headers for auth decisions.",
                        cwe_id="CWE-290",
                        owasp="API2:2023 Broken Authentication",
                    )
                    break  # One finding per header type

        if original_auth:
            self.client.session.headers["Authorization"] = original_auth

    # ==================================================================
    # BROKEN AUTHENTICATION DETECTION (Week 2)
    # ==================================================================

    def _test_default_credentials(self):
        """Test for default/common credentials on the login endpoint."""
        if not self.config.get("test_default_creds", True):
            return

        log.info("Testing for default credentials...")

        login_paths = ["/api/auth/login", "/api/login", "/auth/login", "/login"]
        default_creds = [
            ("admin", "admin"),
            ("admin", "password"),
            ("admin", "admin123"),
            ("admin", "123456"),
            ("root", "root"),
            ("root", "toor"),
            ("test", "test"),
            ("user", "user"),
            ("demo", "demo"),
            ("guest", "guest"),
        ]

        for login_path in login_paths:
            # Check if login endpoint exists
            probe = self.client.request(
                method="POST", path=login_path,
                json_body={"username": "probe_nonexistent", "password": "probe"},
            )
            if not probe or probe.status_code >= 500:
                continue

            log.info(f"Testing default creds on {login_path}")

            for username, password in default_creds:
                record = self.client.request(
                    method="POST", path=login_path,
                    json_body={"username": username, "password": password},
                )

                if record and record.status_code == 200:
                    try:
                        data = json.loads(record.response_body)
                        if data.get("token") or data.get("access_token"):
                            self._add_finding(
                                severity="CRITICAL",
                                title=f"Default Credentials: {username}/{password}",
                                description=(
                                    f"Login successful with default credentials "
                                    f"'{username}:{password}' at {login_path}."
                                ),
                                endpoint=login_path,
                                evidence={
                                    "username": username,
                                    "response_code": record.status_code,
                                },
                                remediation=(
                                    "Remove default accounts. Enforce strong password policies. "
                                    "Require password change on first login."
                                ),
                                cwe_id="CWE-798",
                                owasp="API2:2023 Broken Authentication",
                            )
                    except (json.JSONDecodeError, KeyError):
                        pass

            break  # Only test the first working login endpoint

    def _test_credential_enumeration(self):
        """Test if the login endpoint reveals valid usernames."""
        if not self.config.get("test_credential_enum", True):
            return

        log.info("Testing for credential enumeration...")

        login_paths = ["/api/auth/login", "/api/login", "/auth/login"]

        for login_path in login_paths:
            # Try a known-likely-valid username
            valid_resp = self.client.request(
                method="POST", path=login_path,
                json_body={"username": "admin", "password": "wrong_password_xyz"},
            )

            # Try a definitely-invalid username
            invalid_resp = self.client.request(
                method="POST", path=login_path,
                json_body={"username": "nonexistent_user_xyz_12345", "password": "wrong"},
            )

            if not valid_resp or not invalid_resp:
                continue

            # Compare responses
            if valid_resp.status_code != invalid_resp.status_code:
                self._add_finding(
                    severity="MEDIUM",
                    title="Credential Enumeration via Status Code",
                    description=(
                        f"Different status codes for valid vs invalid usernames "
                        f"({valid_resp.status_code} vs {invalid_resp.status_code}). "
                        f"Attackers can enumerate valid accounts."
                    ),
                    endpoint=login_path,
                    evidence={
                        "valid_user_status": valid_resp.status_code,
                        "invalid_user_status": invalid_resp.status_code,
                    },
                    remediation="Return identical responses for invalid username and invalid password.",
                    cwe_id="CWE-204",
                    owasp="API2:2023 Broken Authentication",
                )
                break

            # Check response body differences
            if valid_resp.response_body != invalid_resp.response_body:
                # Check if the messages differ in a meaningful way
                try:
                    valid_msg = json.loads(valid_resp.response_body).get("message", "")
                    invalid_msg = json.loads(invalid_resp.response_body).get("message", "")
                    if valid_msg != invalid_msg:
                        self._add_finding(
                            severity="MEDIUM",
                            title="Credential Enumeration via Response Body",
                            description=(
                                f"Different error messages for valid vs invalid usernames. "
                                f"Valid user: '{valid_msg}', Invalid user: '{invalid_msg}'."
                            ),
                            endpoint=login_path,
                            evidence={
                                "valid_user_message": valid_msg,
                                "invalid_user_message": invalid_msg,
                            },
                            remediation="Use a generic message like 'Invalid credentials' for all cases.",
                            cwe_id="CWE-204",
                            owasp="API2:2023 Broken Authentication",
                        )
                except (json.JSONDecodeError, KeyError):
                    pass

                # Check timing difference
                time_diff = abs(valid_resp.elapsed_ms - invalid_resp.elapsed_ms)
                if time_diff > 200:  # > 200ms difference
                    self._add_finding(
                        severity="LOW",
                        title="Credential Enumeration via Timing",
                        description=(
                            f"Timing difference of {time_diff:.0f}ms between valid "
                            f"and invalid username responses."
                        ),
                        endpoint=login_path,
                        evidence={
                            "valid_user_time_ms": valid_resp.elapsed_ms,
                            "invalid_user_time_ms": invalid_resp.elapsed_ms,
                        },
                        remediation="Ensure constant-time comparison for auth operations.",
                        cwe_id="CWE-208",
                        owasp="API2:2023 Broken Authentication",
                    )

            break

    def _test_account_lockout(self):
        """Test if the API implements account lockout after failed attempts."""
        if not self.config.get("test_account_lockout", True):
            return

        log.info("Testing account lockout mechanism...")

        login_paths = ["/api/auth/login", "/api/login", "/auth/login"]
        lockout_threshold = self.config.get("lockout_attempts", 10)

        for login_path in login_paths:
            probe = self.client.request(
                method="POST", path=login_path,
                json_body={"username": "lockout_test_user", "password": "wrong"},
            )
            if not probe or probe.status_code >= 500:
                continue

            # Send multiple failed login attempts
            all_accepted = True
            for i in range(lockout_threshold):
                record = self.client.request(
                    method="POST", path=login_path,
                    json_body={"username": "admin", "password": f"wrong_pass_{i}"},
                )
                if record and record.status_code == 429:
                    all_accepted = False
                    log.info(f"Account locked after {i + 1} attempts")
                    break

            if all_accepted:
                self._add_finding(
                    severity="MEDIUM",
                    title="No Account Lockout Mechanism",
                    description=(
                        f"No account lockout after {lockout_threshold} failed login attempts "
                        f"at {login_path}. Brute-force attacks are possible."
                    ),
                    endpoint=login_path,
                    evidence={"attempts": lockout_threshold},
                    remediation=(
                        "Implement account lockout or progressive delays after "
                        "repeated failed login attempts. Consider CAPTCHA after 3-5 failures."
                    ),
                    cwe_id="CWE-307",
                    owasp="API2:2023 Broken Authentication",
                )

            break

    # ==================================================================
    # SESSION MISUSE SIMULATION (Week 2)
    # ==================================================================

    def _test_session_fixation(self):
        """Test for session fixation vulnerabilities."""
        if not self.config.get("test_session_fixation", True):
            return

        log.info("Testing for session fixation...")

        login_path = "/api/auth/login"
        auth_config = self.global_config["target"].get("auth", {})
        username = auth_config.get("username", "john")
        password = auth_config.get("password", "password123")

        # Get a token before login
        pre_login_token = self.client.get_token()

        # Login to get a new token
        record = self.client.request(
            method="POST", path=login_path,
            json_body={"username": username, "password": password},
        )

        if record and record.status_code == 200:
            try:
                data = json.loads(record.response_body)
                post_login_token = data.get("token", "")

                if post_login_token and pre_login_token and post_login_token == pre_login_token:
                    self._add_finding(
                        severity="HIGH",
                        title="Session Fixation: Token Not Rotated on Login",
                        description=(
                            "The authentication token did not change after successful login. "
                            "An attacker who sets a session token before login can hijack the session."
                        ),
                        endpoint=login_path,
                        evidence={"tokens_identical": True},
                        remediation="Issue a new token/session ID after every successful authentication.",
                        cwe_id="CWE-384",
                        owasp="API2:2023 Broken Authentication",
                    )

                # Check if Set-Cookie headers have proper flags
                set_cookie = record.response_headers.get("Set-Cookie", "")
                if set_cookie:
                    self._check_cookie_security(set_cookie, login_path)

            except (json.JSONDecodeError, KeyError):
                pass

    def _check_cookie_security(self, set_cookie_header: str, endpoint: str):
        """Check session cookie security flags."""
        cookie_lower = set_cookie_header.lower()

        if "httponly" not in cookie_lower:
            self._add_finding(
                severity="MEDIUM",
                title="Session Cookie Missing HttpOnly Flag",
                description="Session cookie is accessible via JavaScript (XSS risk).",
                endpoint=endpoint,
                evidence={"set_cookie": set_cookie_header[:200]},
                remediation="Set the HttpOnly flag on all session cookies.",
                cwe_id="CWE-1004",
                owasp="API2:2023 Broken Authentication",
            )

        if "secure" not in cookie_lower:
            self._add_finding(
                severity="MEDIUM",
                title="Session Cookie Missing Secure Flag",
                description="Session cookie can be sent over unencrypted HTTP.",
                endpoint=endpoint,
                evidence={"set_cookie": set_cookie_header[:200]},
                remediation="Set the Secure flag on all session cookies.",
                cwe_id="CWE-614",
                owasp="API2:2023 Broken Authentication",
            )

        if "samesite" not in cookie_lower:
            self._add_finding(
                severity="LOW",
                title="Session Cookie Missing SameSite Attribute",
                description="Session cookie lacks SameSite attribute (CSRF risk).",
                endpoint=endpoint,
                evidence={"set_cookie": set_cookie_header[:200]},
                remediation="Set SameSite=Strict or SameSite=Lax on session cookies.",
                cwe_id="CWE-1275",
                owasp="API2:2023 Broken Authentication",
            )

    def _test_concurrent_sessions(self):
        """Test if the API allows unlimited concurrent sessions."""
        if not self.config.get("test_concurrent_sessions", True):
            return

        log.info("Testing concurrent session handling...")

        login_path = "/api/auth/login"
        auth_config = self.global_config["target"].get("auth", {})
        username = auth_config.get("username", "john")
        password = auth_config.get("password", "password123")

        # Login multiple times to get multiple tokens
        tokens = []
        for _ in range(3):
            record = self.client.request(
                method="POST", path=login_path,
                json_body={"username": username, "password": password},
            )
            if record and record.status_code == 200:
                try:
                    data = json.loads(record.response_body)
                    tok = data.get("token", "")
                    if tok:
                        tokens.append(tok)
                except (json.JSONDecodeError, KeyError):
                    pass

        if len(tokens) < 2:
            return

        # Test if all tokens are still valid
        all_valid = True
        for tok in tokens:
            self.client.set_token(tok)
            record = self.client.request(method="GET", path="/api/users")
            if not record or record.status_code not in (200, 201):
                all_valid = False
                break

        # Restore original token
        self.client.set_token(self.token)

        if all_valid and len(set(tokens)) > 1:
            self._add_finding(
                severity="LOW",
                title="Unlimited Concurrent Sessions Allowed",
                description=(
                    f"Multiple simultaneous sessions ({len(tokens)}) are active for "
                    f"the same user account. Older sessions are not invalidated."
                ),
                evidence={"concurrent_tokens": len(tokens), "all_valid": True},
                remediation=(
                    "Limit concurrent sessions per user. Optionally invalidate "
                    "older tokens when a new login occurs."
                ),
                cwe_id="CWE-613",
                owasp="API2:2023 Broken Authentication",
            )

    # ==================================================================
    # HELPERS
    # ==================================================================

    def _get_protected_endpoints(self) -> list:
        """Get endpoints that should require authentication."""
        protected = []
        for ep in self.endpoints:
            if hasattr(ep, "security") and ep.security:
                protected.append({"method": ep.method, "path": ep.path})
            else:
                protected.append({"method": ep.method, "path": ep.path})

        if not protected:
            protected = [{"method": "GET", "path": "/api/users"}]

        return protected[:5]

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
