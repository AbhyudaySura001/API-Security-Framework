"""
Unit tests for the Response Comparison and Anomaly Detection Engine.

Covers: ResponseFingerprint creation, response comparison, response set
analysis, data leak detection, error disclosure detection.
"""

import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api_security_tester.utils.response_analyzer import (
    ResponseFingerprint,
    ComparisonResult,
    compare_responses,
    compare_response_set,
    detect_data_leak,
    detect_error_disclosure,
)


# ---------------------------------------------------------------
# Helper: mock RequestRecord
# ---------------------------------------------------------------
class MockRecord:
    def __init__(self, status_code=200, body="", headers=None, elapsed_ms=50.0):
        self.status_code = status_code
        self.response_body = body
        self.response_headers = headers or {"Content-Type": "application/json"}
        self.elapsed_ms = elapsed_ms


# ---------------------------------------------------------------
# ResponseFingerprint
# ---------------------------------------------------------------
class TestFingerprint:
    def test_from_record_basic(self):
        record = MockRecord(200, '{"user": "john", "id": 1}')
        fp = ResponseFingerprint.from_record(record)
        assert fp is not None
        assert fp.status_code == 200
        assert fp.body_length > 0
        assert "user" in fp.json_keys
        assert "id" in fp.json_keys

    def test_from_record_none(self):
        fp = ResponseFingerprint.from_record(None)
        assert fp is None

    def test_json_keys_extracted(self):
        record = MockRecord(200, '{"name": "test", "email": "a@b.com", "role": "user"}')
        fp = ResponseFingerprint.from_record(record)
        assert set(fp.json_keys) == {"name", "email", "role"}
        assert fp.json_key_count == 3

    def test_error_detection(self):
        record = MockRecord(400, '{"error": "Bad request", "detail": "missing field"}')
        fp = ResponseFingerprint.from_record(record)
        assert fp.has_error is True
        # error_message may capture "detail" or "error" field depending on iteration order
        assert fp.error_message is not None
        assert any(msg in fp.error_message for msg in ["Bad request", "missing field"])

    def test_non_json_body(self):
        record = MockRecord(200, "<html>Hello</html>",
                           {"Content-Type": "text/html"})
        fp = ResponseFingerprint.from_record(record)
        assert fp.json_keys == []
        assert fp.body_length > 0

    def test_body_hash_differs(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"a": 1}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(200, '{"a": 2}'))
        assert fp1.body_hash != fp2.body_hash

    def test_body_hash_same(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"a": 1}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(200, '{"a": 1}'))
        assert fp1.body_hash == fp2.body_hash


# ---------------------------------------------------------------
# compare_responses
# ---------------------------------------------------------------
class TestCompareResponses:
    def test_identical(self):
        fp = ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))
        result = compare_responses(fp, fp)
        assert result.same_status is True
        assert result.same_body is True
        assert result.similarity_score == 1.0

    def test_different_status(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(403, '{"error": "forbidden"}'))
        result = compare_responses(fp1, fp2)
        assert result.same_status is False
        assert "200 -> 403" in result.status_diff

    def test_different_body(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"user": "alice"}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(200, '{"user": "bob"}'))
        result = compare_responses(fp1, fp2)
        assert result.same_body is False
        assert result.same_status is True

    def test_extra_keys(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"name": "test"}'))
        fp2 = ResponseFingerprint.from_record(
            MockRecord(200, '{"name": "test", "password": "secret"}'))
        result = compare_responses(fp1, fp2)
        assert "password" in result.extra_keys

    def test_missing_keys(self):
        fp1 = ResponseFingerprint.from_record(
            MockRecord(200, '{"name": "test", "email": "a@b.com"}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(200, '{"name": "test"}'))
        result = compare_responses(fp1, fp2)
        assert "email" in result.missing_keys

    def test_none_handling(self):
        fp = ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))
        result = compare_responses(fp, None)
        assert result.similarity_score == 0.0

    def test_is_different_property(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(403, '{"error": "no"}'))
        result = compare_responses(fp1, fp2)
        assert result.is_different is True

    def test_to_dict(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(200, '{"x": 2}'))
        result = compare_responses(fp1, fp2)
        d = result.to_dict()
        assert "same_status" in d
        assert "similarity_score" in d


# ---------------------------------------------------------------
# compare_response_set
# ---------------------------------------------------------------
class TestCompareSet:
    def test_all_same(self):
        fps = [
            ("a", ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))),
            ("b", ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))),
            ("c", ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))),
        ]
        result = compare_response_set(fps)
        assert result["unique_bodies"] == 1
        assert len(result["outliers"]) == 0

    def test_one_different_status(self):
        fps = [
            ("a", ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))),
            ("b", ResponseFingerprint.from_record(MockRecord(200, '{"x": 1}'))),
            ("c", ResponseFingerprint.from_record(MockRecord(403, '{"error": "no"}'))),
        ]
        result = compare_response_set(fps)
        assert 403 in result["unique_statuses"]
        outlier_labels = [o["label"] for o in result["outliers"]]
        assert "c" in outlier_labels

    def test_all_unique_bodies(self):
        fps = [
            ("a", ResponseFingerprint.from_record(MockRecord(200, '{"user": "alice"}'))),
            ("b", ResponseFingerprint.from_record(MockRecord(200, '{"user": "bob"}'))),
            ("c", ResponseFingerprint.from_record(MockRecord(200, '{"user": "charlie"}'))),
        ]
        result = compare_response_set(fps)
        assert result["unique_bodies"] == 3

    def test_empty_set(self):
        result = compare_response_set([])
        assert "No responses" in result["summary"]


# ---------------------------------------------------------------
# detect_data_leak
# ---------------------------------------------------------------
class TestDataLeak:
    def test_leak_detected(self):
        fp1 = ResponseFingerprint.from_record(
            MockRecord(200, '{"user_id": 1, "username": "alice"}'))
        fp2 = ResponseFingerprint.from_record(
            MockRecord(200, '{"user_id": 2, "username": "bob"}'))
        result = detect_data_leak(fp1, fp2)
        assert result["is_leak"] is True
        assert "user_id" in result["leaked_fields"] or "username" in result["leaked_fields"]

    def test_no_leak_same_data(self):
        fp1 = ResponseFingerprint.from_record(
            MockRecord(200, '{"user_id": 1, "username": "alice"}'))
        fp2 = ResponseFingerprint.from_record(
            MockRecord(200, '{"user_id": 1, "username": "alice"}'))
        result = detect_data_leak(fp1, fp2)
        assert result["is_leak"] is False

    def test_no_leak_no_user_fields(self):
        fp1 = ResponseFingerprint.from_record(MockRecord(200, '{"status": "ok"}'))
        fp2 = ResponseFingerprint.from_record(MockRecord(200, '{"status": "fail"}'))
        result = detect_data_leak(fp1, fp2)
        assert result["is_leak"] is False

    def test_none_handling(self):
        fp = ResponseFingerprint.from_record(MockRecord(200, '{"user_id": 1}'))
        result = detect_data_leak(fp, None)
        assert result["is_leak"] is False


# ---------------------------------------------------------------
# detect_error_disclosure
# ---------------------------------------------------------------
class TestErrorDisclosure:
    def test_stack_trace(self):
        fp = ResponseFingerprint.from_record(
            MockRecord(500, 'Traceback (most recent call last):\n  File "app.py"'))
        disclosures = detect_error_disclosure(fp)
        types = [d["type"] for d in disclosures]
        assert "stack_trace" in types

    def test_sql_error(self):
        fp = ResponseFingerprint.from_record(
            MockRecord(500, 'sqlite3.OperationalError: near "DROP": syntax error'))
        disclosures = detect_error_disclosure(fp)
        types = [d["type"] for d in disclosures]
        assert "sql_error" in types

    def test_internal_path(self):
        fp = ResponseFingerprint.from_record(
            MockRecord(500, 'Error in /home/user/app/main.py'))
        disclosures = detect_error_disclosure(fp)
        types = [d["type"] for d in disclosures]
        assert "internal_path" in types


    def test_no_disclosure(self):
        fp = ResponseFingerprint.from_record(
            MockRecord(200, '{"status": "ok"}'))
        disclosures = detect_error_disclosure(fp)
        assert len(disclosures) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
