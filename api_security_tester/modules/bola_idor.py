"""
Broken Object-Level Authorization (BOLA/IDOR) Detection Module.

Enhanced Week 3 implementation with:
- Horizontal privilege escalation (cross-user access)
- Vertical privilege escalation (role-based bypass)
- Response comparison engine for confirming data leaks
- Sequential vs UUID ID detection
- Object property-level authorization (mass assignment)
- Field-level IDOR
- Path parameter manipulation
- HTTP method tampering
- Parameter pollution attacks

OWASP API Security Top 10: API1 - Broken Object Level Authorization
                            API3 - Broken Object Property Level Authorization
"""

import re
import json
import time
from api_security_tester.utils.logger import log
from api_security_tester.utils.response_analyzer import (
    ResponseFingerprint,
    compare_responses,
    compare_response_set,
    detect_data_leak,
)


class BOLAModule:
    """
    Detects BOLA/IDOR vulnerabilities through multi-strategy testing.
    Uses response comparison to confirm unauthorized data access.
    """

    MODULE_NAME = "bola_idor"

    def __init__(self, client, config, endpoints, global_config):
        self.client = client
        self.config = config
        self.endpoints = endpoints
        self.global_config = global_config
        self.findings = []

        # Extract authenticated user info from token if available
        self.current_user_id = self._extract_user_id()

    def _extract_user_id(self):
        """Try to extract current user ID from JWT token."""
        token = self.client.token
        if not token:
            return None
        try:
            import base64, json as j
            parts = token.split(".")
            if len(parts) >= 2:
                padded = parts[1] + "=" * (4 - len(parts[1]) % 4)
                payload = j.loads(base64.urlsafe_b64decode(padded))
                return payload.get("user_id") or payload.get("sub") or payload.get("id")
        except Exception:
            return None

    def run(self) -> list:
        """Execute all BOLA/IDOR tests."""
        self.findings = []

        log.info("Starting BOLA/IDOR detection tests...")

        # Phase 1: Discover ID-bearing endpoints
        id_endpoints = self._discover_id_endpoints()
        if not id_endpoints:
            log.info("No ID-based endpoints discovered, using default test paths")
            id_endpoints = self._default_test_paths()

        log.info(f"Testing {len(id_endpoints)} ID-bearing endpoints")

        # Phase 2: Run IDOR tests
        for ep_info in id_endpoints:
            self._test_sequential_id_enumeration(ep_info)
            self._test_cross_user_access(ep_info)
            self._test_id_type_confusion(ep_info)

        # Phase 3: Method tampering on all ID endpoints
        for ep_info in id_endpoints:
            self._test_method_tampering(ep_info)

        # Phase 4: Object property-level authorization (mass assignment)
        self._test_mass_assignment()

        # Phase 5: Field-level IDOR (field filtering bypass)
        self._test_field_level_idor()

        # Phase 6: Parameter pollution
        self._test_parameter_pollution()

        # Phase 7: Path manipulation
        self._test_path_manipulation()

        return self.findings

    # ------------------------------------------------------------------
    # Endpoint Discovery
    # ------------------------------------------------------------------

    def _discover_id_endpoints(self) -> list:
        """Find endpoints that use ID parameters (path or query)."""
        id_endpoints = []
        id_pattern = re.compile(r'\{(\w*(?:id|Id|ID)\w*)\}', re.IGNORECASE)
        id_fields = self.config.get("id_field_names",
                                    ["id", "user_id", "uid", "account_id",
                                     "order_id", "item_id", "resource_id"])

        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "GET")

            # Check for ID in path template
            path_match = id_pattern.search(path)
            if path_match:
                id_endpoints.append({
                    "path_template": path,
                    "method": method,
                    "id_param": path_match.group(1),
                    "id_location": "path",
                    "endpoint": ep,
                })
                continue

            # Check for ID in query parameters
            params = ep.parameters if hasattr(ep, "parameters") else []
            for param in params:
                param_name = param.name if hasattr(param, "name") else param.get("name", "")
                if any(idf in param_name.lower() for idf in id_fields):
                    id_endpoints.append({
                        "path_template": path,
                        "method": method,
                        "id_param": param_name,
                        "id_location": "query",
                        "endpoint": ep,
                    })

        log.info(f"Discovered {len(id_endpoints)} endpoints with ID parameters")
        return id_endpoints

    def _default_test_paths(self) -> list:
        return [
            {"path_template": "/api/users/{id}", "method": "GET",
             "id_param": "id", "id_location": "path", "endpoint": None},
            {"path_template": "/api/orders/{id}", "method": "GET",
             "id_param": "id", "id_location": "path", "endpoint": None},
            {"path_template": "/api/profiles/{id}", "method": "GET",
             "id_param": "id", "id_location": "path", "endpoint": None},
            {"path_template": "/api/documents/{id}", "method": "GET",
             "id_param": "id", "id_location": "path", "endpoint": None},
        ]

    # ------------------------------------------------------------------
    # Core IDOR Tests
    # ------------------------------------------------------------------

    def _test_sequential_id_enumeration(self, ep_info: dict):
        """
        Enumerate sequential IDs and use response comparison to confirm IDOR.
        Detects when different IDs return different user-specific data.
        """
        path_template = ep_info["path_template"]
        method = ep_info["method"]
        id_param = ep_info["id_param"]
        id_location = ep_info["id_location"]
        id_range = self.config.get("id_range", [1, 10])

        log.info(f"Enumerating IDs on {method} {path_template} "
                 f"(range: {id_range[0]}-{id_range[1]})")

        fingerprints = []
        raw_records = {}

        for test_id in range(id_range[0], min(id_range[1] + 1, id_range[0] + 15)):
            record = self._send_id_request(ep_info, test_id)
            if not record:
                continue

            fp = ResponseFingerprint.from_record(record)
            if fp and fp.status_code in (200, 201):
                fingerprints.append((f"id_{test_id}", fp))
                raw_records[test_id] = record

        if len(fingerprints) < 2:
            if len(fingerprints) == 1:
                log.info(f"Only 1 ID accessible on {path_template}")
            return

        # Use response comparison engine
        analysis = compare_response_set(fingerprints)
        unique_bodies = analysis["unique_bodies"]

        if unique_bodies > 1:
            # Different IDs return different data — confirm IDOR
            # Also check for actual data leak (user-identifying fields differ)
            ids = sorted(raw_records.keys())
            leak_confirmed = False
            leak_evidence = {}

            if len(ids) >= 2:
                fp_a = ResponseFingerprint.from_record(raw_records[ids[0]])
                fp_b = ResponseFingerprint.from_record(raw_records[ids[1]])
                leak = detect_data_leak(fp_a, fp_b)
                if leak["is_leak"]:
                    leak_confirmed = True
                    leak_evidence = leak["evidence"]

            severity = "CRITICAL" if leak_confirmed else "HIGH"
            desc = (
                f"Successfully accessed {len(fingerprints)} different resources "
                f"via sequential ID enumeration on {method} {path_template}. "
                f"{unique_bodies} unique response bodies detected."
            )
            if leak_confirmed:
                desc += (f" CONFIRMED: User-identifying fields differ between "
                         f"responses (fields: {list(leak_evidence.keys())}), "
                         f"proving cross-user data exposure.")

            self._add_finding(
                severity=severity,
                title=f"IDOR: Sequential ID Enumeration on {path_template}",
                description=desc,
                endpoint=path_template,
                method=method,
                evidence={
                    "accessible_ids": [int(l.split("_")[1]) for l, _ in fingerprints],
                    "unique_bodies": unique_bodies,
                    "leak_confirmed": leak_confirmed,
                    "leak_fields": leak_evidence,
                    "response_analysis": analysis["summary"],
                },
                remediation=(
                    "Implement proper authorization checks on every object access. "
                    "Verify the authenticated user owns or has permission to access "
                    "the requested resource. Use UUIDs instead of sequential IDs."
                ),
                cwe_id="CWE-639",
                owasp="API1:2023 Broken Object Level Authorization",
            )
        elif len(fingerprints) > 1:
            # Same data for all IDs — may be default response
            self._add_finding(
                severity="LOW",
                title=f"IDOR: Multiple IDs Accessible on {path_template}",
                description=(
                    f"Endpoint accepts {len(fingerprints)} different IDs but "
                    f"returns identical responses. May be default data or "
                    f"indicates missing per-resource authorization."
                ),
                endpoint=path_template,
                method=method,
                evidence={
                    "accessible_ids": [int(l.split("_")[1]) for l, _ in fingerprints],
                    "unique_bodies": unique_bodies,
                },
                cwe_id="CWE-639",
                owasp="API1:2023 Broken Object Level Authorization",
            )

    def _test_cross_user_access(self, ep_info: dict):
        """
        Test accessing another user's resource using the current auth token.
        Compares response for own resource vs another user's resource.
        """
        if self.current_user_id is None:
            return

        path_template = ep_info["path_template"]
        method = ep_info["method"]

        # Request own resource
        own_record = self._send_id_request(ep_info, self.current_user_id)
        own_fp = ResponseFingerprint.from_record(own_record)

        if not own_fp or own_fp.status_code not in (200, 201):
            return

        # Try accessing other user IDs
        other_ids = [i for i in range(1, 6) if i != self.current_user_id]

        for other_id in other_ids:
            other_record = self._send_id_request(ep_info, other_id)
            other_fp = ResponseFingerprint.from_record(other_record)

            if not other_fp or other_fp.status_code not in (200, 201):
                continue

            # Compare responses
            comparison = compare_responses(own_fp, other_fp)
            leak = detect_data_leak(own_fp, other_fp)

            if comparison.is_different and leak["is_leak"]:
                self._add_finding(
                    severity="CRITICAL",
                    title=f"Cross-User IDOR: {path_template}",
                    description=(
                        f"Authenticated as user {self.current_user_id}, successfully "
                        f"accessed user {other_id}'s data on {method} {path_template}. "
                        f"Leaked fields: {leak['leaked_fields']}."
                    ),
                    endpoint=path_template,
                    method=method,
                    evidence={
                        "own_user_id": self.current_user_id,
                        "other_user_id": other_id,
                        "leaked_fields": leak["leaked_fields"],
                        "leak_evidence": leak["evidence"],
                        "similarity_score": comparison.similarity_score,
                    },
                    remediation=(
                        "Enforce object-level authorization: verify the requesting "
                        "user owns or is permitted to access each resource."
                    ),
                    cwe_id="CWE-639",
                    owasp="API1:2023 Broken Object Level Authorization",
                )
                return  # One finding per endpoint

    def _test_id_type_confusion(self, ep_info: dict):
        """
        Test ID parameter with unexpected types and formats to bypass auth.
        """
        path_template = ep_info["path_template"]
        method = ep_info["method"]

        test_values = [
            ("negative_id", -1),
            ("zero_id", 0),
            ("float_id", "1.5"),
            ("string_id", "admin"),
            ("array_id", "1,2,3"),
            ("wildcard_id", "*"),
            ("sql_id", "1 OR 1=1"),
            ("large_id", 999999999),
        ]

        for test_name, test_val in test_values:
            record = self._send_id_request(ep_info, test_val)
            if not record:
                continue

            fp = ResponseFingerprint.from_record(record)
            if fp and fp.status_code in (200, 201):
                if fp.body_length > 50:  # Non-trivial response
                    self._add_finding(
                        severity="MEDIUM",
                        title=f"ID Type Confusion: {test_name} on {path_template}",
                        description=(
                            f"Endpoint accepted non-standard ID value '{test_val}' "
                            f"and returned data (HTTP {fp.status_code}, "
                            f"{fp.body_length} bytes). This may bypass authorization."
                        ),
                        endpoint=path_template,
                        method=method,
                        evidence={
                            "test_name": test_name,
                            "test_value": str(test_val),
                            "status_code": fp.status_code,
                            "body_length": fp.body_length,
                        },
                        cwe_id="CWE-843",
                        owasp="API1:2023 Broken Object Level Authorization",
                    )

    # ------------------------------------------------------------------
    # Method Tampering
    # ------------------------------------------------------------------

    def _test_method_tampering(self, ep_info: dict):
        """Test if changing HTTP method bypasses authorization."""
        path_template = ep_info["path_template"]
        original_method = ep_info["method"]
        test_methods = self.config.get("test_methods",
                                       ["GET", "PUT", "PATCH", "DELETE", "POST"])

        test_id = self.current_user_id + 1 if self.current_user_id else 1
        test_path = self._resolve_path(ep_info, test_id)

        for method in test_methods:
            if method == original_method:
                continue

            body = None
            if method in ("PUT", "PATCH", "POST"):
                body = {"role": "admin", "email": "test@test.com"}

            record = self.client.request(method=method, path=test_path, json_body=body)

            if record and record.status_code in (200, 201, 204):
                self._add_finding(
                    severity="HIGH",
                    title=f"Method Tampering: {method} on {test_path}",
                    description=(
                        f"Endpoint originally designed for {original_method} also "
                        f"accepts {method} requests (HTTP {record.status_code}). "
                        f"This may allow unauthorized modifications or deletions."
                    ),
                    endpoint=test_path,
                    method=method,
                    evidence={
                        "original_method": original_method,
                        "accepted_method": method,
                        "response_code": record.status_code,
                        "body_length": len(record.response_body),
                    },
                    remediation=(
                        "Explicitly check HTTP methods and enforce authorization "
                        "for each method independently."
                    ),
                    cwe_id="CWE-650",
                    owasp="API1:2023 Broken Object Level Authorization",
                )

    # ------------------------------------------------------------------
    # Mass Assignment (Object Property-Level Authorization)
    # ------------------------------------------------------------------

    def _test_mass_assignment(self):
        """
        Test for mass assignment / object property-level authorization.
        Attempts to set privileged fields (role, admin, permissions) via
        PUT/PATCH/POST requests that should not allow those fields.
        """
        log.info("Testing mass assignment / property-level authorization...")

        privileged_fields = self.config.get("privileged_fields", [
            {"field": "role", "value": "admin"},
            {"field": "is_admin", "value": True},
            {"field": "admin", "value": True},
            {"field": "permissions", "value": ["admin", "write", "delete"]},
            {"field": "privilege", "value": "superuser"},
            {"field": "user_type", "value": "admin"},
            {"field": "access_level", "value": 999},
        ])

        # Find endpoints that accept body data (POST/PUT/PATCH)
        writable_endpoints = []
        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "")
            if method in ("POST", "PUT", "PATCH"):
                writable_endpoints.append({"path": path, "method": method})

        # Also test user endpoints with PUT
        if not writable_endpoints:
            writable_endpoints = [
                {"path": "/api/users/1", "method": "PUT"},
                {"path": "/api/profile", "method": "PUT"},
            ]

        for ep in writable_endpoints[:5]:
            for priv in privileged_fields:
                body = {priv["field"]: priv["value"]}
                record = self.client.request(
                    method=ep["method"],
                    path=ep["path"],
                    json_body=body,
                )
                if not record:
                    continue

                if record.status_code in (200, 201, 204):
                    # Check if the privileged field was accepted
                    try:
                        resp = json.loads(record.response_body)
                        field_in_response = priv["field"] in json.dumps(resp)
                    except (json.JSONDecodeError, ValueError):
                        field_in_response = priv["field"] in record.response_body

                    if field_in_response or record.status_code in (200, 204):
                        self._add_finding(
                            severity="HIGH",
                            title=f"Mass Assignment: {priv['field']} on {ep['path']}",
                            description=(
                                f"Endpoint {ep['method']} {ep['path']} accepted "
                                f"privileged field '{priv['field']}' = {priv['value']}. "
                                f"This may allow privilege escalation via mass assignment."
                            ),
                            endpoint=ep["path"],
                            method=ep["method"],
                            evidence={
                                "field": priv["field"],
                                "value": str(priv["value"]),
                                "status_code": record.status_code,
                            },
                            remediation=(
                                "Implement allowlists for writable fields. Never blindly "
                                "assign all request body fields to the data model. "
                                "Reject or ignore privileged fields in user input."
                            ),
                            cwe_id="CWE-915",
                            owasp="API3:2023 Broken Object Property Level Authorization",
                        )
                        break  # One finding per endpoint

    # ------------------------------------------------------------------
    # Field-Level IDOR
    # ------------------------------------------------------------------

    def _test_field_level_idor(self):
        """
        Test if adding query parameters like ?fields=password or
        ?include=sensitive bypasses field-level access control.
        """
        log.info("Testing field-level IDOR / field filtering bypass...")

        field_params = [
            ("fields", "password,ssn,credit_card,api_key"),
            ("include", "password,secret,token"),
            ("select", "username,password,email,role"),
            ("expand", "credentials,secrets"),
            ("projection", '{"password":1,"api_key":1}'),
        ]

        test_paths = set()
        for ep in self.endpoints:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            method = ep.method if hasattr(ep, "method") else ep.get("method", "")
            if method == "GET" and "{" not in path:
                test_paths.add(path)

        if not test_paths:
            test_paths = {"/api/users", "/api/profile"}

        for path in list(test_paths)[:5]:
            # Baseline request
            baseline_record = self.client.request(method="GET", path=path)
            if not baseline_record or baseline_record.status_code != 200:
                continue
            baseline_fp = ResponseFingerprint.from_record(baseline_record)

            for param_name, param_value in field_params:
                test_record = self.client.request(
                    method="GET", path=path,
                    params={param_name: param_value},
                )
                if not test_record or test_record.status_code != 200:
                    continue

                test_fp = ResponseFingerprint.from_record(test_record)
                comparison = compare_responses(baseline_fp, test_fp)

                # If adding field params changed the response, it might
                # be exposing additional data
                if comparison.extra_keys:
                    sensitive = {"password", "secret", "token", "api_key",
                                 "ssn", "credit_card", "hash"}
                    exposed = sensitive & set(k.lower() for k in comparison.extra_keys)
                    if exposed:
                        self._add_finding(
                            severity="HIGH",
                            title=f"Field-Level IDOR: {path} via {param_name}",
                            description=(
                                f"Adding ?{param_name}={param_value} exposed "
                                f"additional sensitive fields: {comparison.extra_keys}."
                            ),
                            endpoint=path,
                            method="GET",
                            evidence={
                                "param": param_name,
                                "value": param_value,
                                "extra_keys": comparison.extra_keys,
                                "baseline_keys": baseline_fp.json_keys[:10],
                            },
                            cwe_id="CWE-639",
                            owasp="API3:2023 Broken Object Property Level Authorization",
                        )

    # ------------------------------------------------------------------
    # Parameter Pollution
    # ------------------------------------------------------------------

    def _test_parameter_pollution(self):
        """Test HTTP parameter pollution for authorization bypass."""
        log.info("Testing parameter pollution...")

        test_cases = [
            # Duplicate ID parameters
            ("/api/users", {"user_id": ["1", "2"]}),
            # Role elevation via extra params
            ("/api/users", {"id": "1", "admin": "true"}),
            ("/api/users", {"id": "1", "role": "admin"}),
        ]

        for ep in self.endpoints[:5]:
            path = ep.path if hasattr(ep, "path") else ep.get("path", "")
            if "{" not in path:
                test_cases.append((path, {"id": "1", "admin": "true"}))

        for path, params in test_cases:
            record = self.client.request(method="GET", path=path, params=params)

            if record and record.status_code == 200:
                try:
                    body = json.loads(record.response_body)
                    if isinstance(body, dict) and any(
                        k in body for k in ["user_id", "id", "data", "users", "admin_panel"]
                    ):
                        self._add_finding(
                            severity="LOW",
                            title=f"Parameter Pollution: {path}",
                            description=(
                                f"Endpoint accepts duplicate/conflicting parameters "
                                f"({params}). This may enable parameter pollution attacks."
                            ),
                            endpoint=path,
                            evidence={"params": str(params)},
                            remediation="Validate and deduplicate parameters server-side.",
                            cwe_id="CWE-235",
                            owasp="API1:2023 Broken Object Level Authorization",
                        )
                except (json.JSONDecodeError, KeyError):
                    pass

    # ------------------------------------------------------------------
    # Path Manipulation
    # ------------------------------------------------------------------

    def _test_path_manipulation(self):
        """
        Test path-based authorization bypass techniques:
        - Case variation (/api/Users vs /api/users)
        - Trailing slash (/api/admin/users/ vs /api/admin/users)
        - Path traversal (/api/users/../admin/users)
        - URL encoding (/api/%75sers)
        """
        log.info("Testing path manipulation bypasses...")

        # Collect protected paths (ones that returned 401/403 without auth)
        sensitive_paths = self.config.get("sensitive_paths", [
            "/api/admin/users",
            "/api/admin",
            "/api/config",
        ])

        manipulations = [
            ("trailing_slash", lambda p: p + "/"),
            ("double_slash", lambda p: p.replace("/api/", "/api//")),
            ("case_variation", lambda p: p.replace("/admin", "/Admin")),
            ("url_encoded", lambda p: p.replace("/admin", "/%61dmin")),
            ("path_traversal", lambda p: p.replace("/admin/", "/users/../admin/")),
            ("dot_segment", lambda p: p + "/./"),
            ("semicolon", lambda p: p + ";"),
            ("null_byte", lambda p: p + "%00"),
        ]

        for path in sensitive_paths:
            # Get baseline (should be protected or return specific data)
            baseline = self.client.request(method="GET", path=path)
            if not baseline:
                continue

            for manip_name, manip_func in manipulations:
                try:
                    modified_path = manip_func(path)
                except Exception:
                    continue

                record = self.client.request(method="GET", path=modified_path)
                if not record:
                    continue

                # If manipulation changed a 401/403 to 200, it's a bypass
                if baseline.status_code in (401, 403) and record.status_code == 200:
                    self._add_finding(
                        severity="CRITICAL",
                        title=f"Path Bypass: {manip_name} on {path}",
                        description=(
                            f"Path manipulation '{manip_name}' bypassed authorization. "
                            f"Original path returned {baseline.status_code}, "
                            f"modified path '{modified_path}' returned {record.status_code}."
                        ),
                        endpoint=modified_path,
                        method="GET",
                        evidence={
                            "original_path": path,
                            "modified_path": modified_path,
                            "technique": manip_name,
                            "original_status": baseline.status_code,
                            "bypass_status": record.status_code,
                        },
                        remediation=(
                            "Normalize and canonicalize URL paths before authorization "
                            "checks. Strip trailing slashes, decode URL encoding, "
                            "and resolve path segments before matching against ACLs."
                        ),
                        cwe_id="CWE-863",
                        owasp="API1:2023 Broken Object Level Authorization",
                    )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _send_id_request(self, ep_info, test_id):
        """Send a request with a specific ID value."""
        if ep_info["id_location"] == "path":
            test_path = self._resolve_path(ep_info, test_id)
            return self.client.request(method=ep_info["method"], path=test_path)
        else:
            return self.client.request(
                method=ep_info["method"],
                path=ep_info["path_template"],
                params={ep_info["id_param"]: str(test_id)},
            )

    def _resolve_path(self, ep_info, id_value):
        """Replace path template ID placeholder with actual value."""
        return ep_info["path_template"].replace(
            f"{{{ep_info['id_param']}}}", str(id_value)
        )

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
