"""
Unit tests for the enhanced Data Exposure module (Week 4).
Tests PII detection, verbose error analysis, security headers,
CORS misconfiguration, JWT inspection, and hidden file exposure.
"""

import unittest
import json
import base64
from unittest.mock import MagicMock
from dataclasses import dataclass
from api_security_tester.modules.data_exposure import DataExposureModule


@dataclass
class MockRecord:
    status_code: int = 200
    response_body: str = "{}"
    response_headers: dict = None
    elapsed_ms: float = 50.0

    def __post_init__(self):
        if self.response_headers is None:
            self.response_headers = {}


@dataclass
class MockEndpoint:
    path: str = "/api/users"
    method: str = "GET"


def make_module(endpoints=None, config=None, global_config=None):
    client = MagicMock()
    client.delay = 0.1
    if endpoints is None:
        endpoints = [MockEndpoint("/api/users", "GET")]
    if config is None:
        config = {}
    if global_config is None:
        global_config = {
            "target": {
                "base_url": "http://localhost:5000",
                "auth": {"token": "", "username": "john", "password": "password123"},
            }
        }
    return DataExposureModule(client, config, endpoints, global_config), client


class TestModuleAttributes(unittest.TestCase):

    def test_module_name(self):
        mod, _ = make_module()
        self.assertEqual(mod.MODULE_NAME, "data_exposure")

    def test_sensitive_fields_populated(self):
        self.assertGreaterEqual(len(DataExposureModule.SENSITIVE_FIELD_NAMES), 20)
        self.assertIn("password", DataExposureModule.SENSITIVE_FIELD_NAMES)
        self.assertIn("ssn", DataExposureModule.SENSITIVE_FIELD_NAMES)
        self.assertIn("api_key", DataExposureModule.SENSITIVE_FIELD_NAMES)

    def test_pii_patterns_populated(self):
        self.assertGreaterEqual(len(DataExposureModule.PII_PATTERNS), 8)
        self.assertIn("ssn", DataExposureModule.PII_PATTERNS)
        self.assertIn("aws_key", DataExposureModule.PII_PATTERNS)

    def test_hidden_file_paths(self):
        self.assertGreaterEqual(len(DataExposureModule.HIDDEN_FILE_PATHS), 20)
        self.assertIn("/.env", DataExposureModule.HIDDEN_FILE_PATHS)
        self.assertIn("/.git/HEAD", DataExposureModule.HIDDEN_FILE_PATHS)

    def test_debug_admin_paths(self):
        self.assertGreaterEqual(len(DataExposureModule.DEBUG_ADMIN_PATHS), 25)
        self.assertIn("/api/debug", DataExposureModule.DEBUG_ADMIN_PATHS)


class TestPIIDetection(unittest.TestCase):

    def test_ssn_detected(self):
        mod, client = make_module()
        body = json.dumps({"user": "test", "ssn": "123-45-6789"})
        client.get.return_value = MockRecord(status_code=200, response_body=body)

        mod._test_pii_exposure()
        findings = [f for f in mod.findings if "PII Exposure" in f.title]
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_credit_card_detected(self):
        mod, client = make_module()
        body = json.dumps({"card": "4111111111111111"})
        client.get.return_value = MockRecord(status_code=200, response_body=body)

        mod._test_pii_exposure()
        findings = [f for f in mod.findings if "PII Exposure" in f.title]
        self.assertGreaterEqual(len(findings), 1)

    def test_aws_key_detected(self):
        mod, client = make_module()
        body = json.dumps({"key": "AKIAIOSFODNN7EXAMPLE"})
        client.get.return_value = MockRecord(status_code=200, response_body=body)

        mod._test_pii_exposure()
        findings = [f for f in mod.findings if "PII Exposure" in f.title]
        self.assertGreaterEqual(len(findings), 1)

    def test_clean_response_no_pii(self):
        mod, client = make_module()
        body = json.dumps({"username": "john", "email": "john@test.com"})
        client.get.return_value = MockRecord(status_code=200, response_body=body)

        mod._test_pii_exposure()
        # Email alone should not trigger CRITICAL PII finding
        critical = [f for f in mod.findings if f.severity == "CRITICAL" and "PII" in f.title]
        self.assertEqual(len(critical), 0)


class TestVerboseErrors(unittest.TestCase):

    def test_stack_trace_detected(self):
        mod, client = make_module()
        traceback_body = 'Traceback (most recent call last):\n  File "/app/views.py", line 42'
        client.request.return_value = MockRecord(
            status_code=500, response_body=traceback_body
        )

        mod._test_verbose_errors()
        findings = [f for f in mod.findings if "Stack Trace" in f.title]
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_db_error_detected(self):
        mod, client = make_module()
        db_body = "sqlite3.OperationalError: no such table: users"
        client.request.return_value = MockRecord(
            status_code=500, response_body=db_body
        )

        mod._test_verbose_errors()
        findings = [f for f in mod.findings if "Database Error" in f.title]
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_server_version_disclosure(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(
            status_code=404,
            response_body="Not found",
            response_headers={"Server": "Apache/2.4.51"}
        )

        mod._test_verbose_errors()
        findings = [f for f in mod.findings if "Server Version" in f.title]
        self.assertGreaterEqual(len(findings), 1)

    def test_generic_error_no_finding(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(
            status_code=404, response_body='{"error": "Not found"}'
        )

        mod._test_verbose_errors()
        stack_findings = [f for f in mod.findings if "Stack Trace" in f.title]
        db_findings = [f for f in mod.findings if "Database Error" in f.title]
        self.assertEqual(len(stack_findings), 0)
        self.assertEqual(len(db_findings), 0)


class TestDebugEndpoints(unittest.TestCase):

    def test_exposed_secrets_critical(self):
        mod, client = make_module()
        secret_body = json.dumps({"database_url": "postgres://...", "secret": "abc123"})

        def mock_get(path):
            if path == "/api/config":
                return MockRecord(status_code=200, response_body=secret_body)
            return MockRecord(status_code=404, response_body="Not found")

        client.get.side_effect = mock_get

        mod._test_debug_endpoints()
        findings = [f for f in mod.findings if f.severity == "CRITICAL"]
        self.assertGreaterEqual(len(findings), 1)

    def test_exposed_config_high(self):
        mod, client = make_module()
        config_body = json.dumps({"debug": True, "host": "0.0.0.0", "port": 5000})

        def mock_get(path):
            if path == "/api/config":
                return MockRecord(status_code=200, response_body=config_body)
            return MockRecord(status_code=404, response_body="Not found")

        client.get.side_effect = mock_get

        mod._test_debug_endpoints()
        findings = [f for f in mod.findings if f.severity == "HIGH"]
        self.assertGreaterEqual(len(findings), 1)

    def test_all_404_no_findings(self):
        mod, client = make_module()
        client.get.return_value = MockRecord(status_code=404, response_body="Not found")

        mod._test_debug_endpoints()
        self.assertEqual(len(mod.findings), 0)


class TestHiddenFiles(unittest.TestCase):

    def test_env_file_critical(self):
        mod, client = make_module()
        env_content = "JWT_SECRET=supersecret\nDATABASE_URL=postgres://..."

        def mock_get(path):
            if path == "/.env":
                return MockRecord(status_code=200, response_body=env_content)
            return MockRecord(status_code=404, response_body="Not found")

        client.get.side_effect = mock_get

        mod._test_hidden_files()
        findings = [f for f in mod.findings if ".env" in f.title]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_false_404_as_200_skipped(self):
        mod, client = make_module()
        client.get.return_value = MockRecord(
            status_code=200, response_body="404 Page Not Found"
        )

        mod._test_hidden_files()
        self.assertEqual(len(mod.findings), 0)


class TestSecurityHeaders(unittest.TestCase):

    def test_missing_headers_detected(self):
        mod, client = make_module()
        client.get.return_value = MockRecord(
            status_code=200, response_headers={}
        )

        mod._test_security_headers()
        findings = [f for f in mod.findings if "Missing Security Headers" in f.title]
        self.assertGreaterEqual(len(findings), 1)

    def test_all_headers_present_no_critical_finding(self):
        mod, client = make_module()
        headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-XSS-Protection": "1; mode=block",
            "Cache-Control": "no-store",
            "Referrer-Policy": "strict-origin",
            "Permissions-Policy": "camera=()",
        }
        client.get.return_value = MockRecord(status_code=200, response_headers=headers)

        mod._test_security_headers()
        missing = [f for f in mod.findings if "Missing Security Headers" in f.title]
        self.assertEqual(len(missing), 0)

    def test_weak_hsts_detected(self):
        mod, client = make_module()
        client.get.return_value = MockRecord(
            status_code=200,
            response_headers={"Strict-Transport-Security": "max-age=3600"}
        )

        mod._test_security_headers()
        hsts = [f for f in mod.findings if "HSTS" in f.title]
        self.assertGreaterEqual(len(hsts), 1)


class TestCORS(unittest.TestCase):

    def test_wildcard_cors_detected(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(
            status_code=200,
            response_headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            }
        )

        mod._test_cors_misconfiguration()
        findings = [f for f in mod.findings if "CORS" in f.title]
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_origin_reflection_detected(self):
        mod, client = make_module()

        def mock_request(**kwargs):
            origin = kwargs.get("headers", {}).get("Origin", "")
            return MockRecord(
                status_code=200,
                response_headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                }
            )

        client.request.side_effect = mock_request

        mod._test_cors_misconfiguration()
        findings = [f for f in mod.findings if "CORS" in f.title]
        self.assertGreaterEqual(len(findings), 1)

    def test_no_cors_headers_no_finding(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(
            status_code=200, response_headers={}
        )

        mod._test_cors_misconfiguration()
        cors_findings = [f for f in mod.findings if "CORS" in f.title]
        self.assertEqual(len(cors_findings), 0)


class TestHTTPMethodDisclosure(unittest.TestCase):

    def test_trace_enabled(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(
            status_code=200,
            response_body="TRACE /api/users HTTP/1.1\nHost: ..."
        )

        mod._test_http_method_disclosure()
        findings = [f for f in mod.findings if "TRACE" in f.title]
        self.assertGreaterEqual(len(findings), 1)


class TestJWTInspection(unittest.TestCase):

    def _make_jwt(self, payload):
        header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).rstrip(b"=")
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
        sig = base64.urlsafe_b64encode(b"fake_signature").rstrip(b"=")
        return f"{header.decode()}.{body.decode()}.{sig.decode()}"

    def test_sensitive_claims_detected(self):
        token = self._make_jwt({"sub": "1", "password": "secret123", "exp": 9999999999})
        mod, client = make_module(
            global_config={"target": {"auth": {"token": token}}}
        )

        mod._test_jwt_sensitive_claims()
        findings = [f for f in mod.findings if "Sensitive Data in JWT" in f.title]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_missing_security_claims(self):
        token = self._make_jwt({"sub": "1", "username": "john"})
        mod, client = make_module(
            global_config={"target": {"auth": {"token": token}}}
        )

        mod._test_jwt_sensitive_claims()
        findings = [f for f in mod.findings if "Missing Security Claims" in f.title]
        self.assertEqual(len(findings), 1)

    def test_no_token_skips(self):
        mod, client = make_module(
            global_config={"target": {"auth": {"token": ""}}}
        )

        mod._test_jwt_sensitive_claims()
        self.assertEqual(len(mod.findings), 0)


class TestSensitiveFieldEnumeration(unittest.TestCase):

    def test_password_field_detected(self):
        mod, client = make_module()
        body = json.dumps({"username": "john", "password": "secret", "email": "j@test.com"})
        client.request.return_value = MockRecord(status_code=200, response_body=body)

        mod._test_sensitive_field_enumeration()
        findings = [f for f in mod.findings if "Sensitive Fields" in f.title]
        self.assertGreaterEqual(len(findings), 1)

    def test_clean_response(self):
        mod, client = make_module()
        body = json.dumps({"username": "john", "email": "j@test.com", "name": "John"})
        client.request.return_value = MockRecord(status_code=200, response_body=body)

        mod._test_sensitive_field_enumeration()
        findings = [f for f in mod.findings if "Sensitive Fields" in f.title]
        self.assertEqual(len(findings), 0)

    def test_nested_field_extraction(self):
        mod, _ = make_module()
        data = {"user": {"profile": {"password": "secret", "name": "John"}}}
        field_names = set()
        mod._extract_field_names(data, field_names)
        self.assertIn("password", field_names)
        self.assertIn("name", field_names)
        self.assertIn("user", field_names)


class TestAPIVersionExposure(unittest.TestCase):

    def test_multiple_versions_detected(self):
        mod, client = make_module()

        def mock_get(path):
            if path in ("/api/v1/users", "/api/v2/users"):
                return MockRecord(status_code=200, response_body='[{"id": 1}]')
            return MockRecord(status_code=404, response_body="Not found")

        client.get.side_effect = mock_get

        mod._test_api_version_exposure()
        findings = [f for f in mod.findings if "API Versions" in f.title]
        self.assertEqual(len(findings), 1)

    def test_single_version_no_finding(self):
        mod, client = make_module()

        def mock_get(path):
            if path == "/api/v1/users":
                return MockRecord(status_code=200, response_body='[{"id": 1}]')
            return MockRecord(status_code=404, response_body="Not found")

        client.get.side_effect = mock_get

        mod._test_api_version_exposure()
        findings = [f for f in mod.findings if "API Versions" in f.title]
        self.assertEqual(len(findings), 0)


class TestRunIntegration(unittest.TestCase):

    def test_run_returns_list(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=200, response_body="{}")
        client.get.return_value = MockRecord(status_code=404, response_body="Not found")

        result = mod.run()
        self.assertIsInstance(result, list)

    def test_run_resets_findings(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=200, response_body="{}")
        client.get.return_value = MockRecord(status_code=404, response_body="Not found")

        mod.run()
        c1 = len(mod.findings)
        mod.run()
        c2 = len(mod.findings)
        self.assertEqual(c1, c2)


if __name__ == "__main__":
    unittest.main()
