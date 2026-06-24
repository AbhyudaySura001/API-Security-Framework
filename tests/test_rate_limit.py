"""
Unit tests for the enhanced Rate Limiting module (Week 4).
Tests rate limit detection, bypass techniques, resource consumption,
and brute-force protection analysis.
"""

import unittest
from unittest.mock import MagicMock, patch, PropertyMock
from dataclasses import dataclass
from api_security_tester.modules.rate_limit import RateLimitModule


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
    """Create a RateLimitModule with mocked dependencies."""
    client = MagicMock()
    client.delay = 0.1
    if endpoints is None:
        endpoints = [MockEndpoint("/api/users", "GET"), MockEndpoint("/api/search", "GET")]
    if config is None:
        config = {"requests_count": 10, "time_window_seconds": 5, "threshold_percentage": 95}
    if global_config is None:
        global_config = {
            "target": {
                "base_url": "http://localhost:5000",
                "auth": {
                    "login_endpoint": "/api/auth/login",
                    "username": "john",
                    "password": "password123",
                },
            }
        }
    return RateLimitModule(client, config, endpoints, global_config), client


class TestRateLimitModuleAttributes(unittest.TestCase):
    """Test module class attributes and initialization."""

    def test_module_name(self):
        mod, _ = make_module()
        self.assertEqual(mod.MODULE_NAME, "rate_limit")

    def test_ip_spoof_headers_populated(self):
        self.assertGreaterEqual(len(RateLimitModule.IP_SPOOF_HEADERS), 8)
        self.assertIn("X-Forwarded-For", RateLimitModule.IP_SPOOF_HEADERS)
        self.assertIn("X-Real-IP", RateLimitModule.IP_SPOOF_HEADERS)
        self.assertIn("CF-Connecting-IP", RateLimitModule.IP_SPOOF_HEADERS)

    def test_user_agents_populated(self):
        self.assertGreaterEqual(len(RateLimitModule.USER_AGENTS), 5)
        # Should include diverse agent strings
        agents_joined = " ".join(RateLimitModule.USER_AGENTS)
        self.assertIn("Windows", agents_joined)
        self.assertIn("Macintosh", agents_joined)
        self.assertIn("Linux", agents_joined)

    def test_rate_limit_headers_list(self):
        self.assertGreaterEqual(len(RateLimitModule.RATE_LIMIT_HEADERS), 8)
        self.assertIn("Retry-After", RateLimitModule.RATE_LIMIT_HEADERS)
        self.assertIn("X-RateLimit-Limit", RateLimitModule.RATE_LIMIT_HEADERS)

    def test_initialization(self):
        mod, client = make_module()
        self.assertIs(mod.client, client)
        self.assertEqual(mod.findings, [])


class TestBasicRateLimitDetection(unittest.TestCase):
    """Test Phase 1: basic rate limit detection via rapid requests."""

    def test_no_rate_limit_generates_finding(self):
        mod, client = make_module()
        # All requests return 200 (no rate limiting)
        client.request.return_value = MockRecord(status_code=200, elapsed_ms=30)

        mod._test_rate_limit(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"},
            count=10, window=5, threshold=95
        )
        # Should find "No Rate Limiting" finding
        titles = [f.title for f in mod.findings]
        self.assertTrue(any("No Rate Limiting" in t for t in titles))

    def test_rate_limited_endpoint_no_finding(self):
        mod, client = make_module()
        # First 3 succeed, then 429s
        responses = [MockRecord(status_code=200)] * 3 + [MockRecord(status_code=429)] * 7
        client.request.side_effect = responses

        mod._test_rate_limit(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"},
            count=10, window=5, threshold=95
        )
        # Should NOT find "No Rate Limiting" since blocking happened
        no_rl = [f for f in mod.findings if "No Rate Limiting" in f.title]
        self.assertEqual(len(no_rl), 0)

    def test_response_degradation_detected(self):
        mod, client = make_module()
        # Simulate degradation: fast at start, slow at end
        fast = [MockRecord(status_code=200, elapsed_ms=50)] * 8
        slow = [MockRecord(status_code=200, elapsed_ms=2000)] * 8
        client.request.side_effect = fast + slow

        mod._test_rate_limit(
            {"method": "GET", "path": "/api/test", "original_path": "/api/test"},
            count=16, window=10, threshold=95
        )
        degradation = [f for f in mod.findings if "Degradation" in f.title]
        self.assertGreaterEqual(len(degradation), 1)

    def test_restores_client_delay(self):
        mod, client = make_module()
        client.delay = 0.5
        client.request.return_value = MockRecord(status_code=200)

        mod._test_rate_limit(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"},
            count=5, window=3, threshold=95
        )
        self.assertEqual(client.delay, 0.5)


class TestRateLimitHeaders(unittest.TestCase):
    """Test Phase 2: rate limit header analysis."""

    def test_no_headers_generates_info_finding(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(response_headers={})

        mod._check_rate_limit_headers(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"}
        )
        findings = [f for f in mod.findings if "No Rate Limit Headers" in f.title]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "INFO")

    def test_inconsistent_headers_detected(self):
        mod, client = make_module()
        # Remaining > Limit is inconsistent
        client.request.return_value = MockRecord(
            response_headers={"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "200"}
        )

        mod._check_rate_limit_headers(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"}
        )
        findings = [f for f in mod.findings if "Inconsistent" in f.title]
        self.assertEqual(len(findings), 1)

    def test_valid_headers_no_finding(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(
            response_headers={"X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "50"}
        )

        mod._check_rate_limit_headers(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"}
        )
        self.assertEqual(len(mod.findings), 0)


class TestIPSpoofBypass(unittest.TestCase):
    """Test Phase 3: IP header spoofing bypass."""

    def test_bypass_detected(self):
        mod, client = make_module()
        # First 20 requests: mix of 200 and 429 (rate limit exists)
        baseline = [MockRecord(status_code=200)] * 10 + [MockRecord(status_code=429)] * 10
        # Spoofed requests succeed (bypass works)
        spoofed = [MockRecord(status_code=200)] * 10
        client.request.side_effect = baseline + spoofed

        mod._test_ip_spoof_bypass(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"}
        )
        findings = [f for f in mod.findings if "IP Spoofing" in f.title]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_no_rate_limit_skips_bypass(self):
        mod, client = make_module()
        # All 200s - no rate limit exists
        client.request.return_value = MockRecord(status_code=200)

        mod._test_ip_spoof_bypass(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"}
        )
        self.assertEqual(len(mod.findings), 0)


class TestLoginRateLimit(unittest.TestCase):
    """Test Phase 5: login brute-force protection."""

    def test_no_login_rate_limit(self):
        mod, client = make_module()
        client.post.return_value = MockRecord(status_code=401)

        mod._test_login_rate_limit()
        findings = [f for f in mod.findings if "No Rate Limit on Login" in f.title]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_login_rate_limited(self):
        mod, client = make_module()
        responses = [MockRecord(status_code=401)] * 5 + [MockRecord(status_code=429)] * 20
        client.post.side_effect = responses

        mod._test_login_rate_limit()
        findings = [f for f in mod.findings if "No Rate Limit on Login" in f.title]
        self.assertEqual(len(findings), 0)

    def test_no_account_lockout(self):
        mod, client = make_module()
        client.post.return_value = MockRecord(status_code=401)

        mod._test_account_lockout()
        findings = [f for f in mod.findings if "No Account Lockout" in f.title]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_account_lockout_detected(self):
        mod, client = make_module()
        responses = [MockRecord(status_code=401)] * 5 + [MockRecord(status_code=429)]
        client.post.side_effect = responses

        mod._test_account_lockout()
        findings = [f for f in mod.findings if "No Account Lockout" in f.title]
        self.assertEqual(len(findings), 0)


class TestResourceConsumption(unittest.TestCase):
    """Test Phase 6: resource consumption attacks."""

    def test_large_payload_accepted(self):
        mod, client = make_module()
        # Server accepts all payload sizes
        client.request.return_value = MockRecord(status_code=200)

        mod._test_large_payload(
            {"method": "POST", "path": "/api/users", "original_path": "/api/users"}
        )
        findings = [f for f in mod.findings if "No Request Size Limit" in f.title]
        self.assertEqual(len(findings), 1)

    def test_large_payload_rejected(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=413)

        mod._test_large_payload(
            {"method": "POST", "path": "/api/users", "original_path": "/api/users"}
        )
        self.assertEqual(len(mod.findings), 0)

    def test_skips_get_endpoints(self):
        mod, client = make_module()
        mod._test_large_payload(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"}
        )
        client.request.assert_not_called()

    def test_deep_nesting_slow_response(self):
        mod, client = make_module(
            endpoints=[MockEndpoint("/api/users", "POST")]
        )
        client.request.return_value = MockRecord(status_code=200, elapsed_ms=2000)

        mod._test_deep_nesting()
        findings = [f for f in mod.findings if "Deep Nesting" in f.title]
        self.assertEqual(len(findings), 1)


class TestEndpointDiscovery(unittest.TestCase):
    """Test endpoint discovery for rate limit testing."""

    def test_uses_provided_endpoints(self):
        eps = [MockEndpoint("/api/items", "GET"), MockEndpoint("/api/orders/{id}", "GET")]
        mod, _ = make_module(endpoints=eps)

        test_eps = mod._get_test_endpoints()
        self.assertEqual(len(test_eps), 2)
        # Path params should be replaced
        self.assertEqual(test_eps[1]["path"], "/api/orders/1")

    def test_fallback_endpoints(self):
        mod, _ = make_module(endpoints=[])
        test_eps = mod._get_test_endpoints()
        self.assertGreaterEqual(len(test_eps), 1)
        paths = [ep["path"] for ep in test_eps]
        self.assertIn("/api/users", paths)


class TestRunIntegration(unittest.TestCase):
    """Test the full run() method orchestration."""

    def test_run_returns_findings_list(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=200)
        client.post.return_value = MockRecord(status_code=401)
        client.get.return_value = MockRecord(status_code=200, response_body="{}")

        findings = mod.run()
        self.assertIsInstance(findings, list)

    def test_run_resets_findings(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=200)
        client.post.return_value = MockRecord(status_code=401)
        client.get.return_value = MockRecord(status_code=200, response_body="{}")

        # Run twice, findings should not accumulate
        mod.run()
        count1 = len(mod.findings)
        mod.run()
        count2 = len(mod.findings)
        self.assertEqual(count1, count2)


class TestFindingStructure(unittest.TestCase):
    """Test that findings have correct structure and fields."""

    def test_finding_has_required_fields(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=200, elapsed_ms=30)

        mod._test_rate_limit(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"},
            count=10, window=5, threshold=95
        )

        if mod.findings:
            f = mod.findings[0]
            self.assertEqual(f.module, "rate_limit")
            self.assertIn(f.severity, ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
            self.assertTrue(len(f.title) > 0)
            self.assertTrue(len(f.description) > 0)
            self.assertTrue(len(f.cwe_id) > 0)

    def test_finding_evidence_is_dict(self):
        mod, client = make_module()
        client.request.return_value = MockRecord(status_code=200)

        mod._test_rate_limit(
            {"method": "GET", "path": "/api/users", "original_path": "/api/users"},
            count=10, window=5, threshold=95
        )
        for f in mod.findings:
            self.assertIsInstance(f.evidence, dict)


if __name__ == "__main__":
    unittest.main()
