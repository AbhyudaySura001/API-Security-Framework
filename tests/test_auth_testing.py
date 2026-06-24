"""
Unit tests for Week 2 Authentication Testing Module.

Covers: JWT attack primitives (jwt_utils), including none algorithm,
payload tampering, expired/future tokens, brute force, algorithm confusion,
kid injection, JWK/JKU injection, claim escalation, and token age analysis.
"""

import os
import sys
import time
import json
import base64
import hmac
import hashlib
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api_security_tester.utils.jwt_utils import (
    decode_jwt,
    forge_jwt_none_algorithm,
    forge_jwt_tampered_payload,
    forge_jwt_expired,
    forge_jwt_future,
    brute_force_jwt_secret,
    forge_jwt_with_secret,
    analyze_jwt,
    forge_jwt_algorithm_confusion,
    forge_jwt_kid_injection,
    forge_jwt_jwk_injection,
    forge_jwt_claim_escalation,
    get_token_age,
)


# ---------------------------------------------------------------
# Helper
# ---------------------------------------------------------------
def _make_jwt(payload=None, secret="testsecret"):
    if payload is None:
        payload = {"user_id": 2, "username": "john", "role": "user",
                   "iat": int(time.time()), "exp": int(time.time()) + 3600}

    def b64url(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header = b64url(json.dumps({"typ": "JWT", "alg": "HS256"}).encode())
    pay = b64url(json.dumps(payload).encode())
    signing_input = f"{header}.{pay}"
    sig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64url(sig)}"


SAMPLE_TOKEN = _make_jwt()
WORDLIST = ["password", "secret", "testsecret", "admin", "key123"]


# ---------------------------------------------------------------
# decode_jwt
# ---------------------------------------------------------------
class TestDecodeJWT:
    def test_decode_valid(self):
        result = decode_jwt(SAMPLE_TOKEN)
        assert result is not None
        assert result["payload"]["username"] == "john"

    def test_decode_header(self):
        result = decode_jwt(SAMPLE_TOKEN)
        assert result["header"]["alg"] == "HS256"

    def test_decode_invalid_token(self):
        result = decode_jwt("not.a.jwt")
        assert result is None or isinstance(result, dict)

    def test_decode_empty(self):
        result = decode_jwt("")
        assert result is None


# ---------------------------------------------------------------
# forge_jwt_none_algorithm
# ---------------------------------------------------------------
class TestNoneAlgorithm:
    def test_produces_tokens(self):
        tokens = forge_jwt_none_algorithm(SAMPLE_TOKEN)
        assert isinstance(tokens, list)
        assert len(tokens) >= 3

    def test_none_in_header(self):
        tokens = forge_jwt_none_algorithm(SAMPLE_TOKEN)
        for t in tokens:
            decoded = decode_jwt(t)
            if decoded:
                alg = decoded["header"].get("alg", "").lower()
                assert alg == "none"

    def test_preserves_payload(self):
        tokens = forge_jwt_none_algorithm(SAMPLE_TOKEN)
        for t in tokens:
            decoded = decode_jwt(t)
            if decoded:
                assert decoded["payload"].get("username") == "john"


# ---------------------------------------------------------------
# forge_jwt_tampered_payload (returns dict)
# ---------------------------------------------------------------
class TestTamperedPayload:
    def test_returns_dict(self):
        result = forge_jwt_tampered_payload(SAMPLE_TOKEN, {"role": "admin"})
        assert isinstance(result, dict)
        assert "token" in result
        assert "technique" in result

    def test_tampered_payload_has_admin(self):
        result = forge_jwt_tampered_payload(SAMPLE_TOKEN, {"role": "admin"})
        decoded = decode_jwt(result["token"])
        assert decoded is not None
        assert decoded["payload"].get("role") == "admin"

    def test_preserves_other_fields(self):
        result = forge_jwt_tampered_payload(SAMPLE_TOKEN, {"role": "admin"})
        decoded = decode_jwt(result["token"])
        assert decoded["payload"].get("username") == "john"
        assert decoded["payload"].get("user_id") == 2


# ---------------------------------------------------------------
# forge_jwt_expired / forge_jwt_future (return dict)
# ---------------------------------------------------------------
class TestExpiredFuture:
    def test_expired_returns_dict(self):
        result = forge_jwt_expired(SAMPLE_TOKEN)
        assert isinstance(result, dict)
        assert "token" in result

    def test_expired_token_has_past_exp(self):
        result = forge_jwt_expired(SAMPLE_TOKEN)
        decoded = decode_jwt(result["token"])
        assert decoded is not None
        assert decoded["payload"]["exp"] < time.time()

    def test_future_returns_dict(self):
        result = forge_jwt_future(SAMPLE_TOKEN)
        assert isinstance(result, dict)
        assert "token" in result

    def test_future_token_has_future_iat(self):
        result = forge_jwt_future(SAMPLE_TOKEN)
        decoded = decode_jwt(result["token"])
        assert decoded is not None
        assert decoded["payload"]["iat"] > time.time()


# ---------------------------------------------------------------
# brute_force_jwt_secret (requires wordlist arg)
# ---------------------------------------------------------------
class TestBruteForce:
    def test_finds_known_secret(self):
        token = _make_jwt(secret="testsecret")
        result = brute_force_jwt_secret(token, WORDLIST)
        assert isinstance(result, dict)
        assert result["secret"] == "testsecret"

    def test_returns_none_for_unknown_secret(self):
        token = _make_jwt(secret="tHiS-iS-A-v3ry-Str0nG-S3cr3t-2024!")
        result = brute_force_jwt_secret(token, WORDLIST)
        assert result is None


# ---------------------------------------------------------------
# analyze_jwt
# ---------------------------------------------------------------
class TestAnalyzeJWT:
    def test_returns_dict(self):
        result = analyze_jwt(SAMPLE_TOKEN)
        assert isinstance(result, dict)

    def test_has_header_and_payload(self):
        result = analyze_jwt(SAMPLE_TOKEN)
        assert "header" in result
        assert "payload" in result
        assert result["header"]["alg"] == "HS256"

    def test_has_findings(self):
        result = analyze_jwt(SAMPLE_TOKEN)
        assert "findings" in result
        assert isinstance(result["findings"], list)

    def test_detects_role_field(self):
        result = analyze_jwt(SAMPLE_TOKEN)
        findings_text = json.dumps(result["findings"])
        assert "role" in findings_text.lower()


# ---------------------------------------------------------------
# forge_jwt_algorithm_confusion (Week 2) - returns list of dicts
# ---------------------------------------------------------------
class TestAlgorithmConfusion:
    def test_produces_list(self):
        tokens = forge_jwt_algorithm_confusion(SAMPLE_TOKEN)
        assert isinstance(tokens, list)
        assert len(tokens) >= 1

    def test_items_are_dicts(self):
        tokens = forge_jwt_algorithm_confusion(SAMPLE_TOKEN)
        for item in tokens:
            assert isinstance(item, dict)
            assert "token" in item
            assert "technique" in item

    def test_tokens_decodable(self):
        tokens = forge_jwt_algorithm_confusion(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                assert "username" in decoded["payload"]

    def test_technique_names(self):
        tokens = forge_jwt_algorithm_confusion(SAMPLE_TOKEN)
        techniques = [item["technique"] for item in tokens]
        assert any("confusion" in t.lower() or "alg" in t.lower() for t in techniques)


# ---------------------------------------------------------------
# forge_jwt_kid_injection (Week 2) - returns list of dicts
# ---------------------------------------------------------------
class TestKidInjection:
    def test_produces_list(self):
        tokens = forge_jwt_kid_injection(SAMPLE_TOKEN)
        assert isinstance(tokens, list)
        assert len(tokens) >= 3

    def test_items_have_required_keys(self):
        tokens = forge_jwt_kid_injection(SAMPLE_TOKEN)
        for item in tokens:
            assert "token" in item
            assert "technique" in item

    def test_kid_in_header(self):
        tokens = forge_jwt_kid_injection(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                assert "kid" in decoded["header"]

    def test_includes_path_traversal(self):
        tokens = forge_jwt_kid_injection(SAMPLE_TOKEN)
        techniques = [item["technique"] for item in tokens]
        assert any("traversal" in t.lower() or "path" in t.lower() for t in techniques)

    def test_includes_sqli(self):
        tokens = forge_jwt_kid_injection(SAMPLE_TOKEN)
        techniques = [item["technique"] for item in tokens]
        assert any("sqli" in t.lower() or "sql" in t.lower() for t in techniques)


# ---------------------------------------------------------------
# forge_jwt_jwk_injection (Week 2) - returns list of dicts
# ---------------------------------------------------------------
class TestJWKInjection:
    def test_produces_list(self):
        tokens = forge_jwt_jwk_injection(SAMPLE_TOKEN)
        assert isinstance(tokens, list)
        assert len(tokens) >= 1

    def test_items_have_required_keys(self):
        tokens = forge_jwt_jwk_injection(SAMPLE_TOKEN)
        for item in tokens:
            assert "token" in item
            assert "technique" in item

    def test_jwk_or_jku_in_header(self):
        tokens = forge_jwt_jwk_injection(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                header = decoded["header"]
                assert "jwk" in header or "jku" in header

    def test_technique_names(self):
        tokens = forge_jwt_jwk_injection(SAMPLE_TOKEN)
        techniques = [item["technique"] for item in tokens]
        assert any("jwk" in t.lower() or "jku" in t.lower() for t in techniques)


# ---------------------------------------------------------------
# forge_jwt_claim_escalation (Week 2) - returns list of dicts
# ---------------------------------------------------------------
class TestClaimEscalation:
    def test_produces_list(self):
        tokens = forge_jwt_claim_escalation(SAMPLE_TOKEN)
        assert isinstance(tokens, list)
        assert len(tokens) >= 3

    def test_items_have_required_keys(self):
        tokens = forge_jwt_claim_escalation(SAMPLE_TOKEN)
        for item in tokens:
            assert "token" in item
            assert "technique" in item

    def test_escalated_roles(self):
        tokens = forge_jwt_claim_escalation(SAMPLE_TOKEN)
        found_admin = False
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded and decoded["payload"].get("role") == "admin":
                found_admin = True
        assert found_admin

    def test_includes_user_id_swap(self):
        tokens = forge_jwt_claim_escalation(SAMPLE_TOKEN)
        techniques = [item["technique"] for item in tokens]
        assert any("userid" in t.lower() or "swap" in t.lower() for t in techniques)

    def test_includes_scope_escalation(self):
        tokens = forge_jwt_claim_escalation(SAMPLE_TOKEN)
        techniques = [item["technique"] for item in tokens]
        assert any("scope" in t.lower() for t in techniques)


# ---------------------------------------------------------------
# get_token_age (Week 2) - returns dict
# ---------------------------------------------------------------
class TestTokenAge:
    def test_returns_dict(self):
        result = get_token_age(SAMPLE_TOKEN)
        assert isinstance(result, dict)

    def test_has_issued_at(self):
        result = get_token_age(SAMPLE_TOKEN)
        assert "issued_at" in result

    def test_has_age_seconds(self):
        result = get_token_age(SAMPLE_TOKEN)
        assert "age_seconds" in result
        assert result["age_seconds"] >= 0

    def test_has_expiry(self):
        result = get_token_age(SAMPLE_TOKEN)
        assert "expires_at" in result

    def test_has_lifetime(self):
        result = get_token_age(SAMPLE_TOKEN)
        assert "lifetime_seconds" in result
        assert result["lifetime_seconds"] > 0

    def test_is_not_expired(self):
        result = get_token_age(SAMPLE_TOKEN)
        assert result["is_expired"] is False

    def test_expired_token_detected(self):
        expired = forge_jwt_expired(SAMPLE_TOKEN)
        result = get_token_age(expired["token"])
        assert result["is_expired"] is True


# ---------------------------------------------------------------
# Integration: forge + decode round-trip
# ---------------------------------------------------------------
class TestRoundTrip:
    def test_none_alg_round_trip(self):
        tokens = forge_jwt_none_algorithm(SAMPLE_TOKEN)
        for t in tokens:
            decoded = decode_jwt(t)
            if decoded:
                assert decoded["payload"]["user_id"] == 2

    def test_tampered_round_trip(self):
        result = forge_jwt_tampered_payload(SAMPLE_TOKEN, {"role": "admin"})
        decoded = decode_jwt(result["token"])
        assert decoded["payload"]["role"] == "admin"
        assert decoded["payload"]["user_id"] == 2

    def test_kid_injection_round_trip(self):
        tokens = forge_jwt_kid_injection(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                assert decoded["payload"]["user_id"] == 2

    def test_claim_escalation_round_trip(self):
        tokens = forge_jwt_claim_escalation(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                assert "user_id" in decoded["payload"]

    def test_algorithm_confusion_round_trip(self):
        tokens = forge_jwt_algorithm_confusion(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                assert "username" in decoded["payload"]

    def test_jwk_injection_round_trip(self):
        tokens = forge_jwt_jwk_injection(SAMPLE_TOKEN)
        for item in tokens:
            decoded = decode_jwt(item["token"])
            if decoded:
                assert "user_id" in decoded["payload"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
