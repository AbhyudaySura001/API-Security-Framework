"""
Unit tests for the RequestBuilder module.

Covers: path resolution, query parameter building, header injection,
body generation from schema, auth handling, attack-focused builders,
and integration with Endpoint/Parameter objects.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api_security_tester.core.spec_parser import Endpoint, Parameter
from api_security_tester.core.request_builder import RequestBuilder


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------

def make_ep(method="GET", path="/test", params=None, body=None,
            security=None, tags=None):
    return Endpoint(
        path=path,
        method=method,
        parameters=params or [],
        request_body=body or {},
        security=security or [],
        tags=tags or [],
    )


def builder(base_url="http://localhost:5000"):
    return RequestBuilder(base_url=base_url)


# ---------------------------------------------------------------
# Basic Build
# ---------------------------------------------------------------

class TestBasicBuild:
    def test_simple_get(self):
        b = builder()
        ep = make_ep("GET", "/api/health")
        req = b.build(ep)
        assert req["method"] == "GET"
        assert req["url"] == "http://localhost:5000/api/health"
        assert req["path"] == "/api/health"

    def test_url_construction(self):
        b = RequestBuilder(base_url="https://api.example.com/v2")
        ep = make_ep("POST", "/users")
        req = b.build(ep)
        assert req["url"] == "https://api.example.com/v2/users"

    def test_no_base_url(self):
        b = RequestBuilder(base_url="")
        ep = make_ep("GET", "/test")
        req = b.build(ep)
        assert req["url"] == "/test"

    def test_build_many(self):
        b = builder()
        eps = [make_ep("GET", f"/ep{i}") for i in range(3)]
        reqs = b.build_many(eps)
        assert len(reqs) == 3
        assert all(r["method"] == "GET" for r in reqs)


# ---------------------------------------------------------------
# Path Parameter Resolution
# ---------------------------------------------------------------

class TestPathResolution:
    def test_path_param_from_explicit(self):
        b = builder()
        ep = make_ep("GET", "/users/{user_id}", params=[
            Parameter(name="user_id", location="path", required=True,
                      schema={"type": "integer"})
        ])
        req = b.build(ep, path_params={"user_id": 42})
        assert req["path"] == "/users/42"
        assert "/users/42" in req["url"]

    def test_path_param_from_example(self):
        b = builder()
        ep = make_ep("GET", "/users/{user_id}", params=[
            Parameter(name="user_id", location="path", required=True,
                      schema={"type": "integer"}, example=99)
        ])
        req = b.build(ep)
        assert req["path"] == "/users/99"

    def test_path_param_from_overrides(self):
        b = builder()
        b.set_path_overrides({"user_id": 7})
        ep = make_ep("GET", "/users/{user_id}", params=[
            Parameter(name="user_id", location="path", required=True)
        ])
        req = b.build(ep)
        assert req["path"] == "/users/7"

    def test_explicit_overrides_instance_overrides(self):
        b = builder()
        b.set_path_overrides({"user_id": 7})
        ep = make_ep("GET", "/users/{user_id}", params=[
            Parameter(name="user_id", location="path", required=True)
        ])
        req = b.build(ep, path_params={"user_id": 100})
        assert req["path"] == "/users/100"

    def test_path_param_fallback(self):
        """Unknown path var with no parameter definition gets '1'."""
        b = builder()
        ep = make_ep("GET", "/items/{item_id}")
        req = b.build(ep)
        assert req["path"] == "/items/1"

    def test_multiple_path_params(self):
        b = builder()
        ep = make_ep("GET", "/users/{user_id}/orders/{order_id}", params=[
            Parameter(name="user_id", location="path", example=5),
            Parameter(name="order_id", location="path", example=10),
        ])
        req = b.build(ep)
        assert req["path"] == "/users/5/orders/10"


# ---------------------------------------------------------------
# Query Parameters
# ---------------------------------------------------------------

class TestQueryParams:
    def test_required_query_params(self):
        b = builder()
        ep = make_ep("GET", "/search", params=[
            Parameter(name="q", location="query", required=True,
                      schema={"type": "string"}, example="admin")
        ])
        req = b.build(ep)
        assert req["params"]["q"] == "admin"

    def test_optional_excluded(self):
        b = builder()
        ep = make_ep("GET", "/list", params=[
            Parameter(name="page", location="query", required=False,
                      schema={"type": "integer"}, example=1)
        ])
        req = b.build(ep, include_optional=False)
        assert req["params"] == {} or "page" not in (req["params"] or {})

    def test_optional_included_by_default(self):
        b = builder()
        ep = make_ep("GET", "/list", params=[
            Parameter(name="page", location="query", required=False,
                      schema={"type": "integer"}, example=1)
        ])
        req = b.build(ep)
        assert req["params"]["page"] == 1

    def test_query_param_enum(self):
        b = builder()
        ep = make_ep("GET", "/list", params=[
            Parameter(name="role", location="query",
                      enum=["admin", "user", "mod"])
        ])
        req = b.build(ep)
        assert req["params"]["role"] == "admin"  # first enum value

    def test_explicit_query_override(self):
        b = builder()
        ep = make_ep("GET", "/search", params=[
            Parameter(name="q", location="query", example="default")
        ])
        req = b.build(ep, query_params={"q": "injected"})
        assert req["params"]["q"] == "injected"

    def test_extra_explicit_params(self):
        """Explicit params not in spec are still included."""
        b = builder()
        ep = make_ep("GET", "/search")
        req = b.build(ep, query_params={"extra": "value"})
        assert req["params"]["extra"] == "value"


# ---------------------------------------------------------------
# Headers
# ---------------------------------------------------------------

class TestHeaders:
    def test_auth_header_included(self):
        b = builder()
        b.set_auth(token="test-jwt-token")
        ep = make_ep("GET", "/protected", security=[{"bearer": []}])
        req = b.build(ep)
        assert req["headers"]["Authorization"] == "Bearer test-jwt-token"

    def test_auth_header_excluded(self):
        b = builder()
        b.set_auth(token="test-jwt-token")
        ep = make_ep("GET", "/protected")
        req = b.build(ep, include_auth=False)
        assert "Authorization" not in req["headers"]

    def test_api_key_header(self):
        b = builder()
        b.set_auth(api_key="sk-12345")
        ep = make_ep("GET", "/api")
        req = b.build(ep)
        assert req["headers"]["X-API-Key"] == "sk-12345"

    def test_spec_header_params(self):
        b = builder()
        ep = make_ep("GET", "/search", params=[
            Parameter(name="X-Request-ID", location="header",
                      schema={"type": "string", "format": "uuid"})
        ])
        req = b.build(ep)
        assert "X-Request-ID" in req["headers"]

    def test_explicit_header_override(self):
        b = builder()
        ep = make_ep("GET", "/test")
        req = b.build(ep, headers={"X-Custom": "custom-value"})
        assert req["headers"]["X-Custom"] == "custom-value"

    def test_clear_auth(self):
        b = builder()
        b.set_auth(token="tok")
        b.clear_auth()
        ep = make_ep("GET", "/test")
        req = b.build(ep)
        assert "Authorization" not in req["headers"]


# ---------------------------------------------------------------
# Body Generation
# ---------------------------------------------------------------

class TestBodyGeneration:
    def test_no_body_for_get(self):
        b = builder()
        ep = make_ep("GET", "/test")
        req = b.build(ep)
        assert req["json_body"] is None

    def test_body_from_schema(self):
        b = builder()
        ep = make_ep("POST", "/users", body={
            "schema": {
                "type": "object",
                "properties": {
                    "username": {"type": "string", "example": "john"},
                    "email": {"type": "string", "format": "email"},
                },
                "required": ["username", "email"],
            }
        })
        req = b.build(ep)
        body = req["json_body"]
        assert body["username"] == "john"
        assert body["email"] == "test@example.com"

    def test_body_with_integer(self):
        b = builder()
        ep = make_ep("POST", "/orders", body={
            "schema": {
                "type": "object",
                "properties": {
                    "quantity": {"type": "integer", "minimum": 1, "maximum": 999},
                }
            }
        })
        req = b.build(ep)
        assert isinstance(req["json_body"]["quantity"], int)
        assert 1 <= req["json_body"]["quantity"] <= 999

    def test_body_with_enum(self):
        b = builder()
        ep = make_ep("POST", "/items", body={
            "schema": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["active", "inactive"]},
                }
            }
        })
        req = b.build(ep)
        assert req["json_body"]["status"] == "active"

    def test_body_with_nested_object(self):
        b = builder()
        ep = make_ep("POST", "/complex", body={
            "schema": {
                "type": "object",
                "properties": {
                    "address": {
                        "type": "object",
                        "properties": {
                            "city": {"type": "string", "example": "NYC"},
                        }
                    }
                }
            }
        })
        req = b.build(ep)
        assert req["json_body"]["address"]["city"] == "NYC"

    def test_body_with_array(self):
        b = builder()
        ep = make_ep("POST", "/batch", body={
            "schema": {
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {"type": "string"}
                    }
                }
            }
        })
        req = b.build(ep)
        assert isinstance(req["json_body"]["items"], list)

    def test_explicit_body(self):
        b = builder()
        ep = make_ep("POST", "/users", body={
            "schema": {"properties": {"name": {"type": "string"}}}
        })
        req = b.build(ep, body={"name": "explicit"})
        assert req["json_body"]["name"] == "explicit"

    def test_body_overrides(self):
        b = builder()
        b.set_body_overrides({"role": "admin"})
        ep = make_ep("POST", "/users", body={
            "schema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "example": "test"},
                    "role": {"type": "string", "example": "user"},
                }
            }
        })
        req = b.build(ep)
        assert req["json_body"]["role"] == "admin"  # overridden
        assert req["json_body"]["name"] == "test"   # from schema


# ---------------------------------------------------------------
# Value Generation
# ---------------------------------------------------------------

class TestValueGeneration:
    def test_string_format_email(self):
        b = builder()
        ep = make_ep("POST", "/x", body={
            "schema": {"type": "object", "properties": {
                "email": {"type": "string", "format": "email"}
            }}
        })
        req = b.build(ep)
        assert "@" in req["json_body"]["email"]

    def test_string_format_uuid(self):
        b = builder()
        ep = make_ep("POST", "/x", body={
            "schema": {"type": "object", "properties": {
                "id": {"type": "string", "format": "uuid"}
            }}
        })
        req = b.build(ep)
        assert "-" in req["json_body"]["id"]

    def test_string_format_date(self):
        b = builder()
        ep = make_ep("POST", "/x", body={
            "schema": {"type": "object", "properties": {
                "d": {"type": "string", "format": "date"}
            }}
        })
        req = b.build(ep)
        assert "2025" in req["json_body"]["d"]

    def test_boolean_default(self):
        b = builder()
        ep = make_ep("POST", "/x", body={
            "schema": {"type": "object", "properties": {
                "flag": {"type": "boolean"}
            }}
        })
        req = b.build(ep)
        assert req["json_body"]["flag"] is True

    def test_integer_with_default(self):
        b = builder()
        ep = make_ep("GET", "/list", params=[
            Parameter(name="page", location="query",
                      schema={"type": "integer", "default": 5})
        ])
        req = b.build(ep)
        assert req["params"]["page"] == 5


# ---------------------------------------------------------------
# Attack-Focused Builders
# ---------------------------------------------------------------

class TestAttackBuilders:
    def test_build_without_auth(self):
        b = builder()
        b.set_auth(token="valid-token")
        ep = make_ep("GET", "/secret", security=[{"bearer": []}])
        req = b.build_without_auth(ep)
        assert "Authorization" not in req["headers"]

    def test_build_with_tampered_token(self):
        b = builder()
        b.set_auth(token="valid-token")
        ep = make_ep("GET", "/secret", security=[{"bearer": []}])
        req = b.build_with_tampered_token(ep, "tampered.jwt.token")
        assert req["headers"]["Authorization"] == "Bearer tampered.jwt.token"

    def test_build_with_different_id(self):
        b = builder()
        ep = make_ep("GET", "/users/{user_id}", params=[
            Parameter(name="user_id", location="path", example=1)
        ])
        req = b.build_with_different_id(ep, "user_id", 9999)
        assert "/users/9999" in req["url"]

    def test_build_with_payload_query(self):
        b = builder()
        ep = make_ep("GET", "/search", params=[
            Parameter(name="q", location="query", example="normal")
        ])
        req = b.build_with_payload(ep, "q", "' OR 1=1--", inject_in="query")
        assert req["params"]["q"] == "' OR 1=1--"

    def test_build_with_payload_body(self):
        b = builder()
        ep = make_ep("POST", "/login", body={
            "schema": {"type": "object", "properties": {
                "username": {"type": "string"}
            }}
        })
        req = b.build_with_payload(ep, "username", "<script>alert(1)</script>",
                                    inject_in="body")
        assert req["json_body"]["username"] == "<script>alert(1)</script>"

    def test_build_with_payload_header(self):
        b = builder()
        ep = make_ep("GET", "/test")
        req = b.build_with_payload(ep, "X-Evil", "malicious", inject_in="header")
        assert req["headers"]["X-Evil"] == "malicious"

    def test_build_with_payload_path(self):
        b = builder()
        ep = make_ep("GET", "/items/{id}", params=[
            Parameter(name="id", location="path")
        ])
        req = b.build_with_payload(ep, "id", "../../../etc/passwd",
                                    inject_in="path")
        assert "../../../etc/passwd" in req["path"]


# ---------------------------------------------------------------
# Overrides & Clear
# ---------------------------------------------------------------

class TestOverrides:
    def test_clear_overrides(self):
        b = builder()
        b.set_path_overrides({"id": 5})
        b.set_query_overrides({"q": "test"})
        b.set_body_overrides({"name": "x"})
        b.clear_overrides()
        ep = make_ep("GET", "/items/{id}", params=[
            Parameter(name="id", location="path", example=99)
        ])
        req = b.build(ep)
        assert req["path"] == "/items/99"  # uses example, not override

    def test_repr(self):
        b = builder()
        assert "localhost" in repr(b)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
