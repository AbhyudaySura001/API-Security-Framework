"""
Unit tests for the expanded payload library and PayloadMutator.

Covers: payload list completeness, mutation strategies,
encoding correctness, format variant generation.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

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
    WEAK_JWT_SECRETS,
    PayloadMutator,
)


class TestPayloadLists:
    def test_sqli_count(self):
        assert len(SQL_INJECTION_PAYLOADS) >= 20

    def test_nosql_count(self):
        assert len(NOSQL_INJECTION_PAYLOADS) >= 10

    def test_xss_count(self):
        assert len(XSS_PAYLOADS) >= 10

    def test_cmdi_count(self):
        assert len(COMMAND_INJECTION_PAYLOADS) >= 10

    def test_ssrf_count(self):
        assert len(SSRF_PAYLOADS) >= 15

    def test_path_traversal_count(self):
        assert len(PATH_TRAVERSAL_PAYLOADS) >= 8

    def test_template_count(self):
        assert len(TEMPLATE_INJECTION_PAYLOADS) >= 8

    def test_format_string_count(self):
        assert len(FORMAT_STRING_PAYLOADS) >= 5

    def test_sqli_has_union(self):
        joined = " ".join(SQL_INJECTION_PAYLOADS)
        assert "UNION" in joined

    def test_sqli_has_time_based(self):
        joined = " ".join(SQL_INJECTION_PAYLOADS)
        assert "SLEEP" in joined or "WAITFOR" in joined

    def test_nosql_has_operators(self):
        has_gt = any(isinstance(p, dict) and "$gt" in p for p in NOSQL_INJECTION_PAYLOADS)
        assert has_gt

    def test_ssrf_has_metadata(self):
        joined = " ".join(SSRF_PAYLOADS)
        assert "169.254.169.254" in joined

    def test_ssrf_has_localhost(self):
        joined = " ".join(SSRF_PAYLOADS)
        assert "127.0.0.1" in joined

    def test_path_traversal_has_etc_passwd(self):
        joined = " ".join(PATH_TRAVERSAL_PAYLOADS)
        assert "etc/passwd" in joined

    def test_template_has_expression(self):
        joined = " ".join(str(p) for p in TEMPLATE_INJECTION_PAYLOADS)
        assert "{{7*7}}" in joined

    def test_weak_secrets_has_common(self):
        assert "secret" in WEAK_JWT_SECRETS
        assert "password" in WEAK_JWT_SECRETS
        assert "supersecret" in WEAK_JWT_SECRETS


class TestPayloadMutator:
    def test_mutate_returns_list(self):
        variants = PayloadMutator.mutate("test payload")
        assert isinstance(variants, list)

    def test_mutate_produces_variants(self):
        variants = PayloadMutator.mutate("<script>alert(1)</script>")
        assert len(variants) >= 3

    def test_mutate_names_and_values(self):
        variants = PayloadMutator.mutate("test")
        for name, value in variants:
            assert isinstance(name, str)
            assert isinstance(value, str)
            assert value != "test"  # Must be different from original

    def test_url_encode(self):
        variants = PayloadMutator.mutate("<script>", strategies=["url_encode"])
        assert len(variants) == 1
        assert "%3C" in variants[0][1]

    def test_double_url_encode(self):
        variants = PayloadMutator.mutate("<script>", strategies=["double_url_encode"])
        assert len(variants) == 1
        assert "%253C" in variants[0][1]

    def test_html_entity(self):
        variants = PayloadMutator.mutate("AB", strategies=["html_entity"])
        assert len(variants) == 1
        assert "&#65;&#66;" in variants[0][1]

    def test_case_toggle(self):
        variants = PayloadMutator.mutate("Hello", strategies=["case_toggle"])
        assert variants[0][1] == "hELLO"

    def test_null_byte(self):
        variants = PayloadMutator.mutate("test", strategies=["null_byte"])
        assert "%00" in variants[0][1]

    def test_base64_wrap(self):
        variants = PayloadMutator.mutate("test", strategies=["base64_wrap"])
        import base64
        decoded = base64.b64decode(variants[0][1]).decode()
        assert decoded == "test"

    def test_max_variants_limit(self):
        variants = PayloadMutator.mutate("test payload", max_variants=3)
        assert len(variants) <= 3

    def test_specific_strategies(self):
        variants = PayloadMutator.mutate("test",
            strategies=["url_encode", "case_toggle"])
        names = [name for name, _ in variants]
        assert all(n in ("url_encode", "case_toggle") for n in names)

    def test_generate_random_payload(self):
        payload = PayloadMutator.generate_random_payload(30)
        assert len(payload) == 30
        assert payload.isalnum()

    def test_generate_format_variants(self):
        variants = PayloadMutator.generate_format_variants("test")
        names = [name for name, _ in variants]
        assert "original" in names
        assert "url_encoded" in names
        assert "base64" in names
        assert "hex" in names

    def test_comment_insert_sql(self):
        variants = PayloadMutator.mutate("' UNION SELECT NULL--",
            strategies=["comment_insert"])
        if variants:
            assert "/**/" in variants[0][1]

    def test_whitespace_sub(self):
        variants = PayloadMutator.mutate("A B C", strategies=["whitespace_sub"])
        if variants:
            assert " " not in variants[0][1] or variants[0][1] != "A B C"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
