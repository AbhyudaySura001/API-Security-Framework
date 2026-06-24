"""
Response Comparison and Anomaly Detection Engine.

Provides structured comparison between HTTP responses to detect:
- IDOR (different data returned for different user contexts)
- Authorization bypass (response shape changes when auth removed)
- Fuzzing anomalies (unexpected status codes, errors, timing)

Used by both BOLA/IDOR and Fuzzer modules.
"""

import json
import re
import hashlib
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ResponseFingerprint:
    """Captures key characteristics of an HTTP response for comparison."""
    status_code: int
    body_length: int
    body_hash: str
    content_type: str
    json_keys: list = field(default_factory=list)
    json_key_count: int = 0
    json_depth: int = 0
    has_error: bool = False
    error_message: str = ""
    elapsed_ms: float = 0.0
    headers_of_interest: dict = field(default_factory=dict)
    body_sample: str = ""

    @classmethod
    def from_record(cls, record) -> Optional["ResponseFingerprint"]:
        """Build a fingerprint from an HTTPClient RequestRecord."""
        if record is None:
            return None

        body = record.response_body or ""
        content_type = record.response_headers.get("Content-Type", "")

        fp = cls(
            status_code=record.status_code,
            body_length=len(body),
            body_hash=hashlib.md5(body.encode("utf-8", errors="replace")).hexdigest(),
            content_type=content_type,
            elapsed_ms=record.elapsed_ms,
            body_sample=body[:500],
        )

        # Extract JSON structure
        if "json" in content_type.lower() or body.strip().startswith("{"):
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    fp.json_keys = sorted(parsed.keys())
                    fp.json_key_count = len(parsed)
                    fp.json_depth = _json_depth(parsed)

                    # Detect error responses
                    error_keys = {"error", "message", "detail", "errors", "msg"}
                    if error_keys & set(k.lower() for k in parsed.keys()):
                        fp.has_error = True
                        for ek in error_keys:
                            for k, v in parsed.items():
                                if k.lower() == ek and isinstance(v, str):
                                    fp.error_message = v[:200]
                                    break

            except (json.JSONDecodeError, ValueError):
                pass

        # Capture security-relevant headers
        for h in ("X-Content-Type-Options", "X-Frame-Options",
                  "Content-Security-Policy", "Set-Cookie",
                  "WWW-Authenticate", "X-RateLimit-Remaining"):
            val = record.response_headers.get(h)
            if val:
                fp.headers_of_interest[h] = val

        return fp


def _json_depth(obj, current=0):
    """Calculate max nesting depth of a JSON object."""
    if isinstance(obj, dict):
        if not obj:
            return current + 1
        return max(_json_depth(v, current + 1) for v in obj.values())
    elif isinstance(obj, list):
        if not obj:
            return current + 1
        return max(_json_depth(v, current + 1) for v in obj[:10])
    return current


@dataclass
class ComparisonResult:
    """Result of comparing two response fingerprints."""
    same_status: bool = True
    same_body: bool = True
    same_structure: bool = True
    same_keys: bool = True
    status_diff: str = ""
    body_length_diff: int = 0
    body_length_ratio: float = 1.0
    missing_keys: list = field(default_factory=list)
    extra_keys: list = field(default_factory=list)
    timing_diff_ms: float = 0.0
    timing_ratio: float = 1.0
    similarity_score: float = 1.0  # 0.0 = totally different, 1.0 = identical
    details: list = field(default_factory=list)

    @property
    def is_different(self) -> bool:
        return not (self.same_status and self.same_body)

    @property
    def is_structurally_different(self) -> bool:
        return not self.same_structure

    def to_dict(self):
        return {
            "same_status": self.same_status,
            "same_body": self.same_body,
            "same_structure": self.same_structure,
            "status_diff": self.status_diff,
            "body_length_diff": self.body_length_diff,
            "missing_keys": self.missing_keys,
            "extra_keys": self.extra_keys,
            "similarity_score": round(self.similarity_score, 3),
            "details": self.details,
        }


def compare_responses(baseline: ResponseFingerprint,
                      test: ResponseFingerprint) -> ComparisonResult:
    """
    Compare two response fingerprints and return a structured diff.

    Args:
        baseline: The 'expected' or 'authorized' response
        test: The response to compare against baseline

    Returns:
        ComparisonResult with detailed diff information
    """
    result = ComparisonResult()

    if baseline is None or test is None:
        result.same_status = False
        result.same_body = False
        result.similarity_score = 0.0
        result.details.append("One or both responses are None")
        return result

    # Status code comparison
    if baseline.status_code != test.status_code:
        result.same_status = False
        result.status_diff = f"{baseline.status_code} -> {test.status_code}"
        result.details.append(f"Status changed: {result.status_diff}")

    # Body comparison
    if baseline.body_hash != test.body_hash:
        result.same_body = False
        result.body_length_diff = test.body_length - baseline.body_length
        if baseline.body_length > 0:
            result.body_length_ratio = test.body_length / baseline.body_length
        result.details.append(
            f"Body differs: {baseline.body_length} -> {test.body_length} bytes "
            f"(ratio: {result.body_length_ratio:.2f})"
        )

    # Structural comparison (JSON keys)
    if baseline.json_keys and test.json_keys:
        baseline_set = set(baseline.json_keys)
        test_set = set(test.json_keys)
        result.missing_keys = sorted(baseline_set - test_set)
        result.extra_keys = sorted(test_set - baseline_set)
        result.same_keys = not (result.missing_keys or result.extra_keys)
        result.same_structure = result.same_keys and (baseline.json_depth == test.json_depth)

        if result.missing_keys:
            result.details.append(f"Missing keys: {result.missing_keys}")
        if result.extra_keys:
            result.details.append(f"Extra keys: {result.extra_keys}")
    elif baseline.json_keys or test.json_keys:
        result.same_structure = False
        result.details.append("One response has JSON structure, the other doesn't")

    # Timing comparison
    if baseline.elapsed_ms > 0:
        result.timing_diff_ms = test.elapsed_ms - baseline.elapsed_ms
        result.timing_ratio = test.elapsed_ms / baseline.elapsed_ms
        if result.timing_ratio > 3.0:
            result.details.append(
                f"Significant timing difference: {baseline.elapsed_ms:.0f}ms -> "
                f"{test.elapsed_ms:.0f}ms (ratio: {result.timing_ratio:.1f}x)"
            )

    # Calculate overall similarity score
    score = 1.0
    if not result.same_status:
        score -= 0.4
    if not result.same_body:
        score -= 0.3
        # Penalize more if body length is very different
        if result.body_length_ratio < 0.5 or result.body_length_ratio > 2.0:
            score -= 0.1
    if not result.same_structure:
        score -= 0.2
    result.similarity_score = max(0.0, score)

    return result


def compare_response_set(fingerprints: list) -> dict:
    """
    Compare a set of fingerprints to detect outliers / anomalies.

    Args:
        fingerprints: List of (label, ResponseFingerprint) tuples

    Returns:
        Dict with 'unique_statuses', 'unique_bodies', 'outliers', 'summary'
    """
    if not fingerprints:
        return {"unique_statuses": set(), "unique_bodies": 0, "outliers": [], "summary": "No responses"}

    statuses = {}
    body_hashes = {}
    timings = []

    for label, fp in fingerprints:
        if fp is None:
            continue

        statuses.setdefault(fp.status_code, []).append(label)
        body_hashes.setdefault(fp.body_hash, []).append(label)
        timings.append((label, fp.elapsed_ms))

    # Find outliers: responses with unique status or body
    outliers = []
    for status, labels in statuses.items():
        if len(labels) == 1:
            outliers.append({
                "label": labels[0],
                "reason": f"unique status code {status}",
                "type": "status_outlier",
            })

    for body_hash, labels in body_hashes.items():
        if len(labels) == 1:
            outliers.append({
                "label": labels[0],
                "reason": "unique response body",
                "type": "body_outlier",
            })

    # Timing outliers (> 2x median)
    if len(timings) >= 3:
        sorted_timings = sorted(timings, key=lambda x: x[1])
        median_time = sorted_timings[len(sorted_timings) // 2][1]
        if median_time > 0:
            for label, t in timings:
                if t > median_time * 3:
                    outliers.append({
                        "label": label,
                        "reason": f"response time {t:.0f}ms (median: {median_time:.0f}ms)",
                        "type": "timing_outlier",
                    })

    return {
        "unique_statuses": set(statuses.keys()),
        "unique_bodies": len(body_hashes),
        "total_responses": len(fingerprints),
        "outliers": outliers,
        "status_distribution": {k: len(v) for k, v in statuses.items()},
        "summary": (
            f"{len(fingerprints)} responses, "
            f"{len(statuses)} unique statuses, "
            f"{len(body_hashes)} unique bodies, "
            f"{len(outliers)} outliers"
        ),
    }


def detect_data_leak(baseline_fp: ResponseFingerprint,
                     other_fp: ResponseFingerprint) -> dict:
    """
    Check if a response meant for one user exposes another user's data.

    Compares JSON field values between two responses to detect
    when different user contexts return different user-specific data
    (confirming unauthorized access to other users' resources).
    """
    result = {
        "is_leak": False,
        "leaked_fields": [],
        "evidence": {},
    }

    if baseline_fp is None or other_fp is None:
        return result

    try:
        base_json = json.loads(baseline_fp.body_sample)
        other_json = json.loads(other_fp.body_sample)
    except (json.JSONDecodeError, ValueError):
        return result

    if not isinstance(base_json, dict) or not isinstance(other_json, dict):
        return result

    # Identify user-identifying fields
    user_fields = {"user_id", "username", "email", "name", "id",
                   "owner", "owner_id", "created_by", "author"}

    for field_name in user_fields:
        base_val = _deep_get(base_json, field_name)
        other_val = _deep_get(other_json, field_name)

        if base_val is not None and other_val is not None and base_val != other_val:
            result["is_leak"] = True
            result["leaked_fields"].append(field_name)
            result["evidence"][field_name] = {
                "baseline_value": str(base_val)[:100],
                "other_value": str(other_val)[:100],
            }

    return result


def _deep_get(obj, key):
    """Recursively search for a key in a nested dict/list."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            result = _deep_get(v, key)
            if result is not None:
                return result
    elif isinstance(obj, list):
        for item in obj[:5]:
            result = _deep_get(item, key)
            if result is not None:
                return result
    return None


def detect_error_disclosure(fp: ResponseFingerprint) -> list:
    """
    Check a response for error information disclosure.

    Returns list of disclosure findings.
    """
    disclosures = []
    body = fp.body_sample if fp else ""

    patterns = {
        "stack_trace": (
            r"(Traceback \(most recent|at [\w.$]+\([\w.]+:\d+\)|"
            r"Exception in thread|\.java:\d+\)|node_modules/)",
            "HIGH", "Stack trace exposed in response"
        ),
        "sql_error": (
            r"(SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL|sqlite3|"
            r"SQLSTATE|Unclosed quotation|quoted string not properly terminated)",
            "CRITICAL", "SQL error message exposed"
        ),
        "internal_path": (
            r"(/home/\w+|/var/www|/usr/local|C:\\\\|/opt/|/srv/)",
            "MEDIUM", "Internal file path exposed"
        ),
        "debug_info": (
            r"(debug|DEBUG|\"debug\":\s*true|stack|backtrace)",
            "MEDIUM", "Debug information in response"
        ),
        "version_info": (
            r"(X-Powered-By|Server:\s*[\w/]+\d|php/\d|nginx/\d|apache/\d)",
            "LOW", "Server version information exposed"
        ),
    }

    for name, (pattern, severity, message) in patterns.items():
        if re.search(pattern, body, re.IGNORECASE):
            disclosures.append({
                "type": name,
                "severity": severity,
                "message": message,
                "pattern": pattern,
            })

    return disclosures
