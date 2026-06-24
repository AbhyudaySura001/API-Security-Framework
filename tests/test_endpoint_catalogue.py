"""
Unit tests for the EndpointCatalogue module.

Covers: adding, deduplication, merging, filtering, statistics,
removal, export, and integration with SpecParser.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api_security_tester.core.spec_parser import SpecParser, Endpoint, Parameter
from api_security_tester.core.endpoint_catalogue import EndpointCatalogue

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
OA3_PATH = os.path.join(FIXTURES, "example_openapi3.json")
SW2_PATH = os.path.join(FIXTURES, "example_swagger2.json")


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------

def make_ep(method="GET", path="/test", tags=None, security=None,
            params=None, body=None, op_id=""):
    return Endpoint(
        path=path,
        method=method,
        operation_id=op_id,
        parameters=params or [],
        request_body=body or {},
        security=security or [],
        tags=tags or [],
    )


def filled_catalogue():
    cat = EndpointCatalogue()
    cat.add(make_ep("GET", "/users", tags=["users"], security=[{"bearer": []}]))
    cat.add(make_ep("POST", "/users", tags=["users"], security=[{"bearer": []}],
                     body={"schema": {"properties": {"name": {}}}}))
    cat.add(make_ep("GET", "/users/{id}", tags=["users"], security=[{"bearer": []}],
                     params=[Parameter(name="id", location="path", required=True)]))
    cat.add(make_ep("DELETE", "/users/{id}", tags=["users"], security=[{"bearer": []}],
                     params=[Parameter(name="id", location="path", required=True)]))
    cat.add(make_ep("GET", "/health", tags=["system"]))
    cat.add(make_ep("POST", "/auth/login", tags=["auth"],
                     body={"schema": {"properties": {"user": {}, "pass": {}}}}))
    return cat


# ---------------------------------------------------------------
# Adding & Deduplication
# ---------------------------------------------------------------

class TestAdding:
    def test_add_single(self):
        cat = EndpointCatalogue()
        assert cat.add(make_ep()) is True
        assert cat.size == 1

    def test_add_duplicate_is_merged(self):
        cat = EndpointCatalogue()
        cat.add(make_ep("GET", "/a", tags=["x"]))
        result = cat.add(make_ep("GET", "/a", tags=["y"]))
        assert result is False  # merged, not new
        assert cat.size == 1
        ep = cat.get("GET", "/a")
        assert "x" in ep.tags
        assert "y" in ep.tags

    def test_add_many(self):
        cat = EndpointCatalogue()
        eps = [make_ep("GET", f"/ep{i}") for i in range(5)]
        new_count = cat.add_many(eps)
        assert new_count == 5
        assert cat.size == 5

    def test_add_many_with_duplicates(self):
        cat = EndpointCatalogue()
        eps = [make_ep("GET", "/dup"), make_ep("GET", "/dup")]
        new_count = cat.add_many(eps)
        assert new_count == 1
        assert cat.size == 1

    def test_different_methods_same_path(self):
        cat = EndpointCatalogue()
        cat.add(make_ep("GET", "/x"))
        cat.add(make_ep("POST", "/x"))
        assert cat.size == 2


# ---------------------------------------------------------------
# Merging Logic
# ---------------------------------------------------------------

class TestMerging:
    def test_merge_parameters(self):
        cat = EndpointCatalogue()
        cat.add(make_ep("GET", "/a", params=[
            Parameter(name="q", location="query")
        ]))
        cat.add(make_ep("GET", "/a", params=[
            Parameter(name="page", location="query")
        ]))
        ep = cat.get("GET", "/a")
        param_names = {p.name for p in ep.parameters}
        assert param_names == {"q", "page"}

    def test_merge_security(self):
        cat = EndpointCatalogue()
        cat.add(make_ep("GET", "/a", security=[{"bearer": []}]))
        cat.add(make_ep("GET", "/a", security=[{"apiKey": []}]))
        ep = cat.get("GET", "/a")
        assert len(ep.security) == 2

    def test_merge_adopts_body(self):
        cat = EndpointCatalogue()
        cat.add(make_ep("POST", "/a"))  # no body
        cat.add(make_ep("POST", "/a", body={"schema": {"properties": {"x": {}}}}))
        ep = cat.get("POST", "/a")
        assert ep.request_body  # body adopted from second add

    def test_merge_keeps_existing_body(self):
        cat = EndpointCatalogue()
        original_body = {"schema": {"properties": {"original": {}}}}
        cat.add(make_ep("POST", "/a", body=original_body))
        cat.add(make_ep("POST", "/a", body={"schema": {"properties": {"other": {}}}}))
        ep = cat.get("POST", "/a")
        assert "original" in ep.request_body["schema"]["properties"]


# ---------------------------------------------------------------
# Retrieval & Filtering
# ---------------------------------------------------------------

class TestFiltering:
    def test_get_existing(self):
        cat = filled_catalogue()
        ep = cat.get("GET", "/users")
        assert ep is not None
        assert ep.method == "GET"

    def test_get_nonexistent(self):
        cat = filled_catalogue()
        assert cat.get("PATCH", "/nonexistent") is None

    def test_filter_by_method(self):
        cat = filled_catalogue()
        gets = cat.by_method("GET")
        assert all(e.method == "GET" for e in gets)
        assert len(gets) == 3  # /users, /users/{id}, /health

    def test_filter_by_tag(self):
        cat = filled_catalogue()
        user_eps = cat.by_tag("users")
        assert all("users" in e.tags for e in user_eps)
        assert len(user_eps) == 4

    def test_filter_authenticated(self):
        cat = filled_catalogue()
        authed = cat.authenticated()
        assert all(e.requires_auth for e in authed)

    def test_filter_unauthenticated(self):
        cat = filled_catalogue()
        unauthed = cat.unauthenticated()
        assert all(not e.requires_auth for e in unauthed)

    def test_filter_with_body(self):
        cat = filled_catalogue()
        bodied = cat.with_body()
        assert all(e.request_body for e in bodied)
        assert len(bodied) == 2  # POST /users, POST /auth/login

    def test_filter_with_path_params(self):
        cat = filled_catalogue()
        path_eps = cat.with_path_params()
        assert len(path_eps) == 2  # GET /users/{id}, DELETE /users/{id}

    def test_filter_by_path_pattern(self):
        cat = filled_catalogue()
        user_paths = cat.filter(path_pattern=r"/users")
        assert len(user_paths) >= 3

    def test_filter_combined(self):
        cat = filled_catalogue()
        result = cat.filter(method="GET", auth_required=True)
        assert all(e.method == "GET" and e.requires_auth for e in result)

    def test_filter_custom_predicate(self):
        cat = filled_catalogue()
        result = cat.filter(custom=lambda e: "login" in e.path)
        assert len(result) == 1
        assert result[0].path == "/auth/login"


# ---------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------

class TestStats:
    def test_stats_structure(self):
        cat = filled_catalogue()
        s = cat.stats()
        assert s["total_endpoints"] == 6
        assert "GET" in s["by_method"]
        assert "users" in s["by_tag"]
        assert isinstance(s["authenticated"], int)
        assert isinstance(s["known_tags"], list)

    def test_stats_counts(self):
        cat = filled_catalogue()
        s = cat.stats()
        assert s["with_request_body"] == 2
        assert s["with_path_params"] == 2


# ---------------------------------------------------------------
# Removal & Clear
# ---------------------------------------------------------------

class TestRemoval:
    def test_remove_existing(self):
        cat = filled_catalogue()
        size_before = cat.size
        assert cat.remove("GET", "/health") is True
        assert cat.size == size_before - 1

    def test_remove_nonexistent(self):
        cat = filled_catalogue()
        assert cat.remove("PATCH", "/nope") is False

    def test_clear(self):
        cat = filled_catalogue()
        cat.clear()
        assert cat.size == 0
        assert len(cat.all) == 0


# ---------------------------------------------------------------
# Export & Dunder Methods
# ---------------------------------------------------------------

class TestExport:
    def test_to_list(self):
        cat = filled_catalogue()
        exported = cat.to_list()
        assert len(exported) == 6
        assert all("method" in e for e in exported)
        assert all("path" in e for e in exported)

    def test_contains(self):
        cat = filled_catalogue()
        ep = make_ep("GET", "/users")
        assert ep in cat

    def test_not_contains(self):
        cat = filled_catalogue()
        ep = make_ep("PATCH", "/nope")
        assert ep not in cat

    def test_len(self):
        cat = filled_catalogue()
        assert len(cat) == 6

    def test_iter(self):
        cat = filled_catalogue()
        count = sum(1 for _ in cat)
        assert count == 6

    def test_repr(self):
        cat = filled_catalogue()
        assert "6 endpoints" in repr(cat)


# ---------------------------------------------------------------
# Integration with SpecParser
# ---------------------------------------------------------------

class TestSpecParserIntegration:
    def test_load_from_parser_oa3(self):
        parser = SpecParser()
        parser.load(OA3_PATH)
        cat = EndpointCatalogue()
        new_count = cat.load_from_parser(parser)
        assert new_count == 13
        assert cat.size == 13

    def test_load_from_parser_sw2(self):
        parser = SpecParser()
        parser.load(SW2_PATH)
        cat = EndpointCatalogue()
        new_count = cat.load_from_parser(parser)
        assert new_count == 5
        assert cat.size == 5

    def test_merge_two_specs(self):
        """Load both OA3 and SW2 specs into one catalogue."""
        oa3 = SpecParser()
        oa3.load(OA3_PATH)
        sw2 = SpecParser()
        sw2.load(SW2_PATH)

        cat = EndpointCatalogue()
        cat.load_from_parser(oa3, source="oa3")
        cat.load_from_parser(sw2, source="sw2")

        # No overlap between specs, so total = 13 + 5
        assert cat.size == 18
        s = cat.stats()
        assert "oa3" in s["sources"]
        assert "sw2" in s["sources"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
