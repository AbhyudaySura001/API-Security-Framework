"""
Unit tests for the enhanced Reporter module (Week 4).
Tests risk scoring, deduplication, OWASP coverage, and report generation.
"""

import os
import json
import unittest
import tempfile
from dataclasses import dataclass, field, asdict
from api_security_tester.core.reporter import (
    Reporter,
    _calculate_risk_score,
    _deduplicate_findings,
    _get_owasp_coverage,
    SEVERITY_COLORS,
    SEVERITY_ORDER,
    OWASP_API_TOP_10,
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
    remediation: str = "Fix the issue"
    cwe_id: str = "CWE-200"
    owasp_category: str = ""

    def to_dict(self):
        return asdict(self)


def make_findings(*specs):
    """Create findings from (severity, title, module, owasp) tuples."""
    findings = []
    for spec in specs:
        sev = spec[0]
        title = spec[1] if len(spec) > 1 else f"Finding {sev}"
        module = spec[2] if len(spec) > 2 else "test"
        owasp = spec[3] if len(spec) > 3 else ""
        findings.append(MockFinding(
            severity=sev, title=title, module=module,
            owasp_category=owasp, endpoint=f"/api/{title.lower().replace(' ', '_')}"
        ))
    return findings


class TestRiskScore(unittest.TestCase):

    def test_zero_findings(self):
        result = _calculate_risk_score([])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["rating"], "PASS")

    def test_critical_findings(self):
        findings = make_findings(("CRITICAL", "A"), ("CRITICAL", "B"), ("CRITICAL", "C"))
        result = _calculate_risk_score(findings)
        self.assertEqual(result["score"], 75)
        self.assertEqual(result["rating"], "CRITICAL")

    def test_mixed_findings(self):
        findings = make_findings(("HIGH", "H"), ("MEDIUM", "M"), ("LOW", "L"))
        result = _calculate_risk_score(findings)
        # 15 + 8 + 3 = 26
        self.assertEqual(result["score"], 26)
        self.assertEqual(result["rating"], "MEDIUM")

    def test_score_capped_at_100(self):
        findings = make_findings(*[("CRITICAL", f"C{i}") for i in range(10)])
        result = _calculate_risk_score(findings)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["max_score"], 100)

    def test_info_only_low_score(self):
        findings = make_findings(("INFO", "I1"), ("INFO", "I2"))
        result = _calculate_risk_score(findings)
        self.assertEqual(result["score"], 2)
        self.assertEqual(result["rating"], "LOW")

    def test_result_structure(self):
        result = _calculate_risk_score(make_findings(("HIGH", "H")))
        self.assertIn("score", result)
        self.assertIn("rating", result)
        self.assertIn("description", result)
        self.assertIn("max_score", result)


class TestDeduplication(unittest.TestCase):

    def test_removes_exact_duplicates(self):
        findings = [
            MockFinding(module="a", title="T1", endpoint="/api/x"),
            MockFinding(module="a", title="T1", endpoint="/api/x"),
        ]
        unique = _deduplicate_findings(findings)
        self.assertEqual(len(unique), 1)

    def test_keeps_different_endpoints(self):
        findings = [
            MockFinding(module="a", title="T1", endpoint="/api/x"),
            MockFinding(module="a", title="T1", endpoint="/api/y"),
        ]
        unique = _deduplicate_findings(findings)
        self.assertEqual(len(unique), 2)

    def test_keeps_different_titles(self):
        findings = [
            MockFinding(module="a", title="T1", endpoint="/api/x"),
            MockFinding(module="a", title="T2", endpoint="/api/x"),
        ]
        unique = _deduplicate_findings(findings)
        self.assertEqual(len(unique), 2)

    def test_empty_list(self):
        self.assertEqual(_deduplicate_findings([]), [])


class TestOWASPCoverage(unittest.TestCase):

    def test_maps_findings_to_categories(self):
        findings = make_findings(
            ("HIGH", "Auth bypass", "auth_bypass", "API2:2023 Broken Authentication"),
            ("CRITICAL", "IDOR", "bola_idor", "API1:2023 BOLA"),
        )
        coverage = _get_owasp_coverage(findings)

        self.assertTrue(coverage["API1:2023"]["covered"])
        self.assertTrue(coverage["API2:2023"]["covered"])
        self.assertFalse(coverage["API4:2023"]["covered"])

    def test_all_categories_present(self):
        coverage = _get_owasp_coverage([])
        self.assertEqual(len(coverage), 10)
        for cat_id in OWASP_API_TOP_10:
            self.assertIn(cat_id, coverage)

    def test_finding_count_correct(self):
        findings = make_findings(
            ("HIGH", "A", "m", "API1:2023 x"),
            ("HIGH", "B", "m", "API1:2023 y"),
        )
        coverage = _get_owasp_coverage(findings)
        self.assertEqual(coverage["API1:2023"]["finding_count"], 2)


class TestConstants(unittest.TestCase):

    def test_severity_colors_complete(self):
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            self.assertIn(sev, SEVERITY_COLORS)

    def test_severity_order_correct(self):
        self.assertTrue(SEVERITY_ORDER["CRITICAL"] < SEVERITY_ORDER["HIGH"])
        self.assertTrue(SEVERITY_ORDER["HIGH"] < SEVERITY_ORDER["MEDIUM"])
        self.assertTrue(SEVERITY_ORDER["MEDIUM"] < SEVERITY_ORDER["LOW"])
        self.assertTrue(SEVERITY_ORDER["LOW"] < SEVERITY_ORDER["INFO"])

    def test_owasp_top_10_complete(self):
        self.assertEqual(len(OWASP_API_TOP_10), 10)


class TestReporterInit(unittest.TestCase):

    def test_default_config(self):
        r = Reporter({})
        self.assertEqual(r.output_dir, "./reports")
        self.assertIn("json", r.formats)
        self.assertTrue(r.include_evidence)

    def test_custom_config(self):
        r = Reporter({
            "reporting": {
                "output_dir": "/tmp/custom",
                "formats": ["json", "html", "markdown"],
                "include_evidence": False,
            }
        })
        self.assertEqual(r.output_dir, "/tmp/custom")
        self.assertIn("markdown", r.formats)
        self.assertFalse(r.include_evidence)


class TestReportGeneration(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.reporter = Reporter({
            "reporting": {
                "output_dir": self.tmpdir,
                "formats": ["json", "html", "markdown"],
                "include_evidence": True,
            }
        })
        self.findings = make_findings(
            ("CRITICAL", "SQL Injection", "fuzzer", "API8:2023 Security Misconfiguration"),
            ("HIGH", "IDOR", "bola_idor", "API1:2023 BOLA"),
            ("MEDIUM", "No Rate Limit", "rate_limit", "API4:2023 Resource Consumption"),
            ("LOW", "Missing Header", "data_exposure"),
            ("INFO", "Version Info", "data_exposure"),
        )
        self.scan_info = {
            "target": "http://localhost:5000",
            "start_time": "2026-04-24 10:00:00",
            "duration_seconds": 30,
            "total_requests": 500,
            "endpoints_tested": 10,
        }

    def test_json_report_generated(self):
        paths = self.reporter.generate(self.findings, self.scan_info)
        self.assertIn("json", paths)
        self.assertTrue(os.path.exists(paths["json"]))

        with open(paths["json"]) as f:
            data = json.load(f)

        self.assertIn("risk_assessment", data)
        self.assertIn("owasp_coverage", data)
        self.assertIn("findings", data)
        self.assertEqual(len(data["findings"]), 5)
        self.assertIn("remediation_priorities", data)

    def test_html_report_generated(self):
        paths = self.reporter.generate(self.findings, self.scan_info)
        self.assertIn("html", paths)
        self.assertTrue(os.path.exists(paths["html"]))

        with open(paths["html"]) as f:
            content = f.read()

        self.assertIn("API Security Test Report", content)
        self.assertIn("localhost:5000", content)
        self.assertIn("SQL Injection", content)
        self.assertIn("OWASP", content)
        self.assertIn("risk-circle", content)

    def test_markdown_report_generated(self):
        paths = self.reporter.generate(self.findings, self.scan_info)
        self.assertIn("markdown", paths)
        self.assertTrue(os.path.exists(paths["markdown"]))

        with open(paths["markdown"]) as f:
            content = f.read()

        self.assertIn("# API Security Test Report", content)
        self.assertIn("Risk Score", content)
        self.assertIn("CRITICAL", content)

    def test_deduplication_in_generate(self):
        dupe_findings = self.findings + [self.findings[0]]  # Add a duplicate
        paths = self.reporter.generate(dupe_findings, self.scan_info)

        with open(paths["json"]) as f:
            data = json.load(f)

        # Should have deduplicated
        self.assertEqual(len(data["findings"]), 5)

    def test_risk_score_in_json(self):
        paths = self.reporter.generate(self.findings, self.scan_info)

        with open(paths["json"]) as f:
            data = json.load(f)

        risk = data["risk_assessment"]
        # CRITICAL=25, HIGH=15, MEDIUM=8, LOW=3, INFO=1 = 52
        self.assertEqual(risk["score"], 52)
        self.assertEqual(risk["rating"], "HIGH")


class TestHelperMethods(unittest.TestCase):

    def setUp(self):
        self.reporter = Reporter({})

    def test_severity_counts(self):
        findings = make_findings(
            ("CRITICAL", "A"), ("HIGH", "B"), ("HIGH", "C"), ("LOW", "D")
        )
        counts = self.reporter._get_severity_counts(findings)
        self.assertEqual(counts["CRITICAL"], 1)
        self.assertEqual(counts["HIGH"], 2)
        self.assertEqual(counts["LOW"], 1)

    def test_group_by_severity(self):
        findings = make_findings(("HIGH", "A"), ("HIGH", "B"), ("LOW", "C"))
        groups = self.reporter._group_by_severity(findings)
        self.assertEqual(len(groups["HIGH"]), 2)
        self.assertEqual(len(groups["LOW"]), 1)

    def test_group_by_module(self):
        findings = [
            MockFinding(module="auth_bypass", title="A"),
            MockFinding(module="auth_bypass", title="B"),
            MockFinding(module="fuzzer", title="C"),
        ]
        groups = self.reporter._group_by_module(findings)
        self.assertEqual(len(groups["auth_bypass"]), 2)
        self.assertEqual(len(groups["fuzzer"]), 1)

    def test_remediation_priorities(self):
        findings = [
            MockFinding(severity="CRITICAL", title="A", remediation="Fix critical issue"),
            MockFinding(severity="HIGH", title="B", remediation="Fix high issue"),
            MockFinding(severity="LOW", title="C", remediation="Fix low issue"),
        ]
        priorities = self.reporter._get_remediation_priorities(findings)
        self.assertEqual(len(priorities), 3)
        self.assertEqual(priorities[0]["severity"], "CRITICAL")
        self.assertEqual(priorities[0]["priority"], 1)

    def test_escape_html(self):
        self.assertEqual(Reporter._esc("<script>"), "&lt;script&gt;")
        self.assertEqual(Reporter._esc('a"b'), "a&quot;b")
        self.assertEqual(Reporter._esc("a&b"), "a&amp;b")

    def test_build_severity_chart_svg(self):
        counts = {"CRITICAL": 3, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        svg = self.reporter._build_severity_chart_svg(counts)
        self.assertIn("<svg", svg)
        self.assertIn("</svg>", svg)

    def test_build_owasp_table(self):
        coverage = _get_owasp_coverage([])
        html = self.reporter._build_owasp_table(coverage)
        self.assertIn("<table", html)
        self.assertIn("API1:2023", html)

    def test_build_findings_html(self):
        findings = make_findings(("CRITICAL", "Test"))
        html = self.reporter._build_findings_html(findings)
        self.assertIn("Test", html)
        self.assertIn("finding-header", html)

    def test_build_priorities_html(self):
        findings = make_findings(("HIGH", "Fix this"))
        html = self.reporter._build_priorities_html(findings)
        self.assertIn("Fix this", html)
        self.assertIn("priority-item", html)

    def test_empty_priorities(self):
        findings = [MockFinding(remediation="")]
        html = self.reporter._build_priorities_html(findings)
        self.assertIn("No specific remediation", html)


if __name__ == "__main__":
    unittest.main()
