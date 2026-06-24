"""
Unit tests for the Confidence Scoring and False-Positive Filtering module (Week 5).
Tests confidence calculation, false positive detection, evidence evaluation,
severity thresholds, and the apply_confidence_filter pipeline.
"""

import unittest
from dataclasses import dataclass, field
from api_security_tester.utils.confidence import (
    get_confidence_label,
    evaluate_response_evidence,
    is_likely_public_endpoint,
    check_false_positive,
    calculate_finding_confidence,
    apply_confidence_filter,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_LOW,
    CONFIDENCE_TENTATIVE,
    DEFAULT_THRESHOLDS,
)


@dataclass
class MockFinding:
    module: str = "test"
    severity: str = "MEDIUM"
    title: str = "Test Finding"
    description: str = "Test description"
    endpoint: str = "/api/test"
    method: str = "GET"
    evidence: dict = field(default_factory=dict)
    remediation: str = "Fix it"
    cwe_id: str = ""
    owasp_category: str = ""
    _confidence: dict = field(default=None, repr=False)


class TestConfidenceLabels(unittest.TestCase):

    def test_high_confidence(self):
        self.assertEqual(get_confidence_label(95), "HIGH")
        self.assertEqual(get_confidence_label(90), "HIGH")
        self.assertEqual(get_confidence_label(100), "HIGH")

    def test_medium_confidence(self):
        self.assertEqual(get_confidence_label(70), "MEDIUM")
        self.assertEqual(get_confidence_label(89), "MEDIUM")

    def test_low_confidence(self):
        self.assertEqual(get_confidence_label(40), "LOW")
        self.assertEqual(get_confidence_label(69), "LOW")

    def test_tentative_confidence(self):
        self.assertEqual(get_confidence_label(0), "TENTATIVE")
        self.assertEqual(get_confidence_label(39), "TENTATIVE")

    def test_clamping(self):
        self.assertEqual(get_confidence_label(-10), "TENTATIVE")
        self.assertEqual(get_confidence_label(150), "HIGH")


class TestResponseEvidence(unittest.TestCase):

    def test_200_with_sensitive_data(self):
        adj = evaluate_response_evidence(200, contains_sensitive_data=True)
        self.assertGreater(adj, 0)

    def test_403_denied(self):
        adj = evaluate_response_evidence(403, expected_status=403)
        # No mismatch, no sensitive data — should be near 0 or negative
        self.assertLessEqual(adj, 0)

    def test_expected_403_got_200(self):
        adj = evaluate_response_evidence(200, expected_status=403)
        self.assertGreater(adj, 0)

    def test_server_error(self):
        adj = evaluate_response_evidence(500)
        self.assertLess(adj, 0)

    def test_connection_error(self):
        adj = evaluate_response_evidence(0)
        self.assertEqual(adj, -30)

    def test_false_positive_in_body(self):
        adj = evaluate_response_evidence(200, body="Request blocked by WAF")
        self.assertLess(adj, 0)

    def test_true_positive_in_body(self):
        adj = evaluate_response_evidence(200, body="SQL syntax error near 'DROP'")
        self.assertGreater(adj, 0)

    def test_baseline_differs(self):
        adj = evaluate_response_evidence(200, response_differs_from_baseline=True)
        self.assertGreater(adj, 0)


class TestPublicEndpoints(unittest.TestCase):

    def test_health_endpoint(self):
        self.assertTrue(is_likely_public_endpoint("/health"))
        self.assertTrue(is_likely_public_endpoint("/api/health/"))

    def test_login_endpoint(self):
        self.assertTrue(is_likely_public_endpoint("/api/auth/login"))
        self.assertTrue(is_likely_public_endpoint("/login"))

    def test_docs_endpoint(self):
        self.assertTrue(is_likely_public_endpoint("/docs"))
        self.assertTrue(is_likely_public_endpoint("/swagger/ui"))
        self.assertTrue(is_likely_public_endpoint("/api-docs"))

    def test_signup_endpoint(self):
        self.assertTrue(is_likely_public_endpoint("/signup"))
        self.assertTrue(is_likely_public_endpoint("/register"))

    def test_private_endpoints(self):
        self.assertFalse(is_likely_public_endpoint("/api/users/1"))
        self.assertFalse(is_likely_public_endpoint("/api/orders"))
        self.assertFalse(is_likely_public_endpoint("/admin/dashboard"))

    def test_static_assets(self):
        self.assertTrue(is_likely_public_endpoint("/static/style.css"))
        self.assertTrue(is_likely_public_endpoint("/favicon.ico"))


class TestFalsePositiveCheck(unittest.TestCase):

    def test_missing_auth_on_public_endpoint(self):
        result = check_false_positive(
            module="auth_bypass",
            title="Missing Auth",
            endpoint="/login",
        )
        self.assertTrue(result["is_fp"])

    def test_missing_auth_on_private_endpoint(self):
        result = check_false_positive(
            module="auth_bypass",
            title="Missing Auth",
            endpoint="/api/users/1/profile",
        )
        self.assertFalse(result["is_fp"])

    def test_bola_with_403(self):
        result = check_false_positive(
            module="bola_idor",
            title="IDOR Detected",
            status_code=403,
        )
        self.assertTrue(result["is_fp"])

    def test_rate_limit_with_429(self):
        result = check_false_positive(
            module="rate_limit",
            title="No Rate Limit",
            status_code=429,
        )
        self.assertTrue(result["is_fp"])

    def test_data_exposure_in_docs(self):
        result = check_false_positive(
            module="data_exposure",
            title="Sensitive Data",
            response_body="See swagger documentation for password field requirements",
        )
        self.assertGreater(result["confidence_penalty"], 0)

    def test_clean_finding(self):
        result = check_false_positive(
            module="fuzzer",
            title="SQL Injection",
            endpoint="/api/search",
            status_code=200,
            response_body="error in SQL syntax near 'OR 1=1'",
        )
        self.assertFalse(result["is_fp"])


class TestCalculateConfidence(unittest.TestCase):

    def test_critical_with_evidence(self):
        result = calculate_finding_confidence(
            severity="CRITICAL",
            module="fuzzer",
            title="SQL Injection",
            evidence={"confirmed": True, "request": "...", "response": "..."},
        )
        # Base CRITICAL=85, +15 confirmed, +5 req/resp = 105 capped to 100
        # But evidence eval may adjust; just check it's high
        self.assertGreaterEqual(result["score"], 70)
        self.assertIn(result["label"], ("HIGH", "MEDIUM"))

    def test_info_no_evidence(self):
        result = calculate_finding_confidence(
            severity="INFO",
            module="data_exposure",
            title="Version Header",
        )
        self.assertLessEqual(result["score"], 50)

    def test_false_positive_detected(self):
        result = calculate_finding_confidence(
            severity="HIGH",
            module="auth_bypass",
            title="Missing Auth",
            endpoint="/health",
        )
        self.assertTrue(result["is_false_positive"])

    def test_result_structure(self):
        result = calculate_finding_confidence(
            severity="MEDIUM", module="test", title="Test"
        )
        self.assertIn("score", result)
        self.assertIn("label", result)
        self.assertIn("is_false_positive", result)
        self.assertIn("adjustments", result)

    def test_baseline_comparison_boosts(self):
        result = calculate_finding_confidence(
            severity="HIGH",
            module="bola_idor",
            title="IDOR",
            evidence={"baseline_comparison": True},
        )
        # Should be boosted above or equal to base HIGH (75)
        self.assertGreaterEqual(result["score"], 75)


class TestApplyConfidenceFilter(unittest.TestCase):

    def test_drops_false_positives(self):
        findings = [
            MockFinding(
                module="auth_bypass", severity="HIGH",
                title="Missing Auth", endpoint="/health",
            ),
            MockFinding(
                module="fuzzer", severity="CRITICAL",
                title="SQL Injection", endpoint="/api/search",
            ),
        ]
        filtered = apply_confidence_filter(findings)
        # The /health one should be dropped as FP
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0].title, "SQL Injection")

    def test_downgrades_low_confidence_critical(self):
        # CRITICAL with no evidence — confidence will be below min_critical
        finding = MockFinding(
            module="test", severity="CRITICAL",
            title="Weak Finding", endpoint="/api/test",
            evidence={},
        )
        # Force low confidence
        finding._confidence = {
            "score": 50, "label": "LOW",
            "is_false_positive": False, "fp_reason": "",
            "adjustments": [],
        }
        filtered = apply_confidence_filter([finding])
        self.assertEqual(len(filtered), 1)
        # Should be downgraded from CRITICAL
        self.assertNotEqual(filtered[0].severity, "CRITICAL")

    def test_keeps_high_confidence_findings(self):
        finding = MockFinding(
            module="fuzzer", severity="HIGH",
            title="Confirmed XSS",
            evidence={"confirmed": True, "request": "x", "response": "y"},
        )
        filtered = apply_confidence_filter([finding])
        self.assertEqual(len(filtered), 1)

    def test_drops_very_low_confidence(self):
        finding = MockFinding(
            module="test", severity="LOW",
            title="Maybe something",
        )
        finding._confidence = {
            "score": 10, "label": "TENTATIVE",
            "is_false_positive": False, "fp_reason": "",
            "adjustments": [],
        }
        filtered = apply_confidence_filter([finding])
        self.assertEqual(len(filtered), 0)

    def test_adds_confidence_to_evidence(self):
        finding = MockFinding(
            module="fuzzer", severity="MEDIUM",
            title="Test", evidence={},
        )
        filtered = apply_confidence_filter([finding])
        if filtered:
            self.assertIn("confidence", filtered[0].evidence)
            self.assertIn("score", filtered[0].evidence["confidence"])

    def test_custom_thresholds(self):
        finding = MockFinding(module="test", severity="LOW", title="Test")
        finding._confidence = {
            "score": 30, "label": "TENTATIVE",
            "is_false_positive": False, "fp_reason": "",
            "adjustments": [],
        }
        # With a very low threshold, it should pass
        lenient = {"min_confidence_to_report": 10, "downgrade_below": 20,
                    "min_confidence_for_critical": 50, "min_confidence_for_high": 30}
        filtered = apply_confidence_filter([finding], lenient)
        self.assertEqual(len(filtered), 1)

    def test_empty_list(self):
        self.assertEqual(apply_confidence_filter([]), [])


class TestHTTPClientDedup(unittest.TestCase):
    """Test dedup cache key generation (without live requests)."""

    def test_cache_key_deterministic(self):
        from api_security_tester.core.http_client import HTTPClient
        config = {
            "target": {"base_url": "http://localhost", "auth": {"type": "none"}},
            "general": {"deduplicate_requests": True},
        }
        client = HTTPClient(config)
        key1 = client._make_cache_key("GET", "/api/test", {})
        key2 = client._make_cache_key("GET", "/api/test", {})
        self.assertEqual(key1, key2)

    def test_cache_key_differs_by_method(self):
        from api_security_tester.core.http_client import HTTPClient
        config = {
            "target": {"base_url": "http://localhost", "auth": {"type": "none"}},
            "general": {},
        }
        client = HTTPClient(config)
        key_get = client._make_cache_key("GET", "/api/test", {})
        key_post = client._make_cache_key("POST", "/api/test", {})
        self.assertNotEqual(key_get, key_post)

    def test_stats_initial(self):
        from api_security_tester.core.http_client import HTTPClient
        config = {
            "target": {"base_url": "http://localhost", "auth": {"type": "none"}},
            "general": {},
        }
        client = HTTPClient(config)
        stats = client.get_stats()
        self.assertEqual(stats["total_requests"], 0)
        self.assertEqual(stats["failed_requests"], 0)
        self.assertEqual(stats["success_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
