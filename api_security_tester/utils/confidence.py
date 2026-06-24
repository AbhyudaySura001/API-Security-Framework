"""
Confidence Scoring and False-Positive Filtering Utility.

Provides a centralized system for:
- Assigning confidence scores (0-100) to findings
- Context-aware false-positive filtering
- Configurable severity thresholds
- Evidence strength evaluation

Week 5 enhancement to reduce false positives and improve detection accuracy.
"""

import re
from typing import Optional


# ─── Confidence Levels ────────────────────────────────────────

CONFIDENCE_HIGH = 90       # Strong evidence, confirmed vulnerability
CONFIDENCE_MEDIUM = 70     # Good indicators but not fully confirmed
CONFIDENCE_LOW = 40        # Possible vulnerability, needs manual review
CONFIDENCE_TENTATIVE = 20  # Weak signal, likely informational

CONFIDENCE_LABELS = {
    (90, 100): "HIGH",
    (70, 89):  "MEDIUM",
    (40, 69):  "LOW",
    (0, 39):   "TENTATIVE",
}


def get_confidence_label(score: int) -> str:
    """Convert a numeric confidence score to a human-readable label."""
    score = max(0, min(100, score))
    for (lo, hi), label in CONFIDENCE_LABELS.items():
        if lo <= score <= hi:
            return label
    return "UNKNOWN"


# ─── Evidence Strength Evaluation ─────────────────────────────

def evaluate_response_evidence(
    status_code: int,
    body: str = "",
    expected_status: int = None,
    contains_sensitive_data: bool = False,
    response_differs_from_baseline: bool = False,
) -> int:
    """
    Score the strength of a response as vulnerability evidence.

    Returns a confidence adjustment (-30 to +30) based on response quality.
    """
    adjustment = 0

    # Strong evidence: got data when we shouldn't have
    if status_code == 200 and contains_sensitive_data:
        adjustment += 25

    # Response differs from baseline (e.g., BOLA returns different user data)
    if response_differs_from_baseline:
        adjustment += 20

    # Expected status mismatch (e.g., expected 403, got 200)
    if expected_status and status_code != expected_status:
        if status_code == 200:
            adjustment += 15  # Got access when denied expected
        elif status_code in (401, 403):
            adjustment -= 20  # Properly denied

    # Weak evidence: generic errors that could be anything
    if status_code >= 500:
        adjustment -= 10  # Server error isn't a confirmed vuln

    # Very weak: connection errors, timeouts
    if status_code == 0:
        adjustment -= 30

    # Body-based adjustments
    if body:
        body_lower = body.lower()
        # False positive indicators
        if any(fp in body_lower for fp in [
            "csrf token", "captcha", "rate limit",
            "request blocked", "waf", "forbidden",
        ]):
            adjustment -= 15

        # True positive indicators
        if any(tp in body_lower for tp in [
            "stack trace", "sql syntax", "password",
            "internal server", "debug",
        ]):
            adjustment += 10

    return max(-30, min(30, adjustment))


# ─── False Positive Filters ──────────────────────────────────

# Patterns that commonly trigger false positives
FALSE_POSITIVE_PATTERNS = {
    "rate_limit": [
        # Login pages that return 200 with error message aren't "no rate limit"
        re.compile(r"invalid (credentials|password|login)", re.I),
        # CAPTCHA-protected pages
        re.compile(r"captcha|recaptcha|hcaptcha", re.I),
    ],
    "data_exposure": [
        # Field names in documentation or schemas aren't data leaks
        re.compile(r"(swagger|openapi|schema|documentation)", re.I),
        # Error messages mentioning "password" in context like "password required"
        re.compile(r"password\s+(is\s+)?required", re.I),
        re.compile(r"please\s+(enter|provide)\s+.*password", re.I),
    ],
    "auth_bypass": [
        # Public endpoints that legitimately don't need auth
        re.compile(r"(health|status|ping|version|docs|swagger)", re.I),
    ],
    "bola_idor": [
        # Public resources that are meant to be accessed by anyone
        re.compile(r"(public|shared|published|open)", re.I),
    ],
}

# HTTP status codes that usually indicate access control is working
ACCESS_DENIED_CODES = {401, 403, 405, 429}

# Endpoints typically meant to be public (shouldn't flag as "missing auth")
PUBLIC_ENDPOINT_PATTERNS = [
    re.compile(r"/health/?$", re.I),
    re.compile(r"/status/?$", re.I),
    re.compile(r"/ping/?$", re.I),
    re.compile(r"/version/?$", re.I),
    re.compile(r"/(docs|swagger|openapi)", re.I),
    re.compile(r"/api-docs", re.I),
    re.compile(r"/login/?$", re.I),
    re.compile(r"/signup/?$", re.I),
    re.compile(r"/register/?$", re.I),
    re.compile(r"/auth/", re.I),
    re.compile(r"/public/", re.I),
    re.compile(r"/favicon", re.I),
    re.compile(r"\.(css|js|png|jpg|ico)$", re.I),
]


def is_likely_public_endpoint(path: str) -> bool:
    """Check if an endpoint is likely meant to be publicly accessible."""
    for pattern in PUBLIC_ENDPOINT_PATTERNS:
        if pattern.search(path):
            return True
    return False


def check_false_positive(
    module: str,
    title: str,
    endpoint: str = "",
    response_body: str = "",
    status_code: int = 0,
) -> dict:
    """
    Check if a finding is likely a false positive.

    Returns:
        {
            "is_fp": bool,
            "reason": str,
            "confidence_penalty": int  (0-50, how much to reduce confidence)
        }
    """
    result = {"is_fp": False, "reason": "", "confidence_penalty": 0}

    # Check module-specific FP patterns
    module_patterns = FALSE_POSITIVE_PATTERNS.get(module, [])
    for pattern in module_patterns:
        if pattern.search(response_body):
            result["confidence_penalty"] += 15
            result["reason"] = f"Response matches false-positive pattern: {pattern.pattern}"

    # Missing auth on public endpoint
    if module == "auth_bypass" and "missing auth" in title.lower():
        if is_likely_public_endpoint(endpoint):
            result["is_fp"] = True
            result["reason"] = f"Endpoint '{endpoint}' is likely public"
            result["confidence_penalty"] = 50
            return result

    # Access denied responses aren't vulnerabilities
    if status_code in ACCESS_DENIED_CODES:
        if module in ("bola_idor", "auth_bypass"):
            result["is_fp"] = True
            result["reason"] = f"Server returned {status_code} (access denied)"
            result["confidence_penalty"] = 50
            return result

    # Rate limit module: distinguish real absence from rate-limited with high threshold
    if module == "rate_limit" and status_code == 429:
        result["is_fp"] = True
        result["reason"] = "Server returned 429 (rate limited)"
        result["confidence_penalty"] = 50
        return result

    # If total penalty exceeds threshold, mark as FP
    if result["confidence_penalty"] >= 40:
        result["is_fp"] = True

    return result


# ─── Confidence Scoring for Findings ─────────────────────────

# Base confidence by severity and module combination
BASE_CONFIDENCE = {
    "CRITICAL": 85,
    "HIGH": 75,
    "MEDIUM": 60,
    "LOW": 45,
    "INFO": 30,
}


def calculate_finding_confidence(
    severity: str,
    module: str,
    title: str = "",
    endpoint: str = "",
    response_body: str = "",
    status_code: int = 0,
    evidence: dict = None,
) -> dict:
    """
    Calculate a confidence score for a finding.

    Returns:
        {
            "score": int (0-100),
            "label": str ("HIGH", "MEDIUM", "LOW", "TENTATIVE"),
            "is_false_positive": bool,
            "fp_reason": str,
            "adjustments": list of (reason, delta) tuples
        }
    """
    base = BASE_CONFIDENCE.get(severity, 50)
    adjustments = []

    # Evidence strength
    if evidence:
        if evidence.get("confirmed", False):
            adjustments.append(("Confirmed by evidence", +15))
        if evidence.get("request") and evidence.get("response"):
            adjustments.append(("Request/response pair captured", +5))
        if evidence.get("baseline_comparison"):
            adjustments.append(("Baseline comparison available", +10))

    # Response evidence
    resp_adj = evaluate_response_evidence(
        status_code=status_code,
        body=response_body,
        contains_sensitive_data=bool(evidence and evidence.get("sensitive_data")),
        response_differs_from_baseline=bool(evidence and evidence.get("baseline_comparison")),
    )
    if resp_adj != 0:
        adjustments.append(("Response evidence evaluation", resp_adj))

    # False positive check
    fp_check = check_false_positive(
        module=module,
        title=title,
        endpoint=endpoint,
        response_body=response_body,
        status_code=status_code,
    )
    if fp_check["confidence_penalty"] > 0:
        adjustments.append((f"FP filter: {fp_check['reason']}", -fp_check["confidence_penalty"]))

    # Calculate final score
    total = base
    for reason, delta in adjustments:
        total += delta
    score = max(0, min(100, total))

    return {
        "score": score,
        "label": get_confidence_label(score),
        "is_false_positive": fp_check["is_fp"],
        "fp_reason": fp_check["reason"],
        "adjustments": adjustments,
    }


# ─── Severity Threshold Configuration ────────────────────────

DEFAULT_THRESHOLDS = {
    "min_confidence_to_report": 25,    # Below this, findings are dropped
    "min_confidence_for_critical": 70,  # CRITICAL findings need this confidence
    "min_confidence_for_high": 50,      # HIGH findings need this confidence
    "downgrade_below": 40,              # Below this, severity is downgraded one level
}

SEVERITY_DOWNGRADE = {
    "CRITICAL": "HIGH",
    "HIGH": "MEDIUM",
    "MEDIUM": "LOW",
    "LOW": "INFO",
    "INFO": "INFO",
}


def apply_confidence_filter(
    findings: list,
    thresholds: dict = None,
) -> list:
    """
    Filter and adjust findings based on confidence scores.

    Each finding must have a 'confidence' dict (from calculate_finding_confidence).
    Adds confidence info to finding.evidence if not already present.

    Returns filtered list of findings with adjusted severities.
    """
    thresholds = thresholds or DEFAULT_THRESHOLDS
    min_report = thresholds.get("min_confidence_to_report", 25)
    min_critical = thresholds.get("min_confidence_for_critical", 70)
    min_high = thresholds.get("min_confidence_for_high", 50)
    downgrade_below = thresholds.get("downgrade_below", 40)

    filtered = []
    for finding in findings:
        # Get or calculate confidence
        conf = getattr(finding, "_confidence", None)
        if conf is None:
            conf = calculate_finding_confidence(
                severity=finding.severity,
                module=finding.module,
                title=finding.title,
                endpoint=getattr(finding, "endpoint", ""),
                evidence=getattr(finding, "evidence", {}),
            )

        score = conf["score"]

        # Drop findings below minimum confidence
        if score < min_report:
            continue

        # Drop confirmed false positives
        if conf["is_false_positive"]:
            continue

        # Enforce minimum confidence for high severities
        if finding.severity == "CRITICAL" and score < min_critical:
            finding.severity = "HIGH"
        if finding.severity == "HIGH" and score < min_high:
            finding.severity = "MEDIUM"

        # Downgrade low-confidence findings
        if score < downgrade_below:
            finding.severity = SEVERITY_DOWNGRADE.get(finding.severity, finding.severity)

        # Store confidence in evidence for reporting
        if hasattr(finding, "evidence") and isinstance(finding.evidence, dict):
            finding.evidence["confidence"] = {
                "score": score,
                "label": conf["label"],
            }

        filtered.append(finding)

    return filtered
