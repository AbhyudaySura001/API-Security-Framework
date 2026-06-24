"""
Unit tests for the enhanced SpecParser module.

Covers: OpenAPI 3.x parsing, Swagger 2.x parsing, $ref resolution,
allOf composition, parameter extraction, security scheme detection,
YAML loading, validation, and factory methods.
"""

import os
import json
import pytest
from unittest.mock import patch, MagicMock

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api_security_tester.core.spec_parser import SpecParser, Endpoint, Parameter

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
OA3_PATH = os.path.join(FIXTURES, "example_openapi3.json")
SW2_PATH = os.path.join(FIXTURES, "example_swagger2.json")


def load_oa3():
    p = SpecParser()
    assert p.load(OA3_PATH)
    return p


def load_sw2():
    p = SpecParser()
    assert p.load(SW2_PATH)
    return p


class TestLoading:
    def test_load_openapi3_json(self):
        parser = load_oa3()
        assert parser.spec_version == "3.0.3"
        assert len(parser.endpoints) > 0

    def test_load_swagger2_json(self):
        parser = load_sw2()
        assert parser.spec_version == "2.0"
        assert len(parser.endpoints) > 0

    def test_load_nonexistent_file(self):
        p = SpecParser()
        assert p.load("/does/not/exist.json") is False

    def test_load_empty_path(self):
        p = SpecParser()
        assert p.load("") is False

    def test_load_from_dict(self):
        with open(OA3_PATH) as f:
            data = json.load(f)
        p = SpecParser()
        assert p.load_from_dict(data)
        assert len(p.endpoints) > 0

    def test_load_from_dict_invalid(self):
        p = SpecParser()
        assert p.load_from_dict("not a dict") is False

    def test_load_unknown_format(self):
        p = SpecParser()
        assert p.load_from_dict({"foo": "bar"}) is False


class TestOpenAPI3:
    def test_endpoint_count(self):
        parser = load_oa3()
        assert len(parser.endpoints) == 13

    def test_methods_extracted(self):
        parser = load_oa3()
        methods = {e.method for e in parser.endpoints}
        assert "GET" in methods
        assert "POST" in methods
        assert "PUT" in methods
        assert "DELETE" in methods

    def test_operation_ids(self):
        parser = load_oa3()
        op_ids = {e.operation_id for e in parser.endpoints}
        assert "loginUser" in op_ids
        assert "getUser" in op_ids
        assert "createOrder" in op_ids
        assert "healthCheck" in op_ids

    def test_tags_extracted(self):
        parser = load_oa3()
        login = [e for e in parser.endpoints if e.operation_id == "loginUser"][0]
        assert "auth" in login.tags

    def test_security_extracted(self):
        parser = load_oa3()
        get_user = [e for e in parser.endpoints if e.operation_id == "getUser"][0]
        assert get_user.requires_auth
        assert len(get_user.security) > 0

    def test_health_endpoint_no_auth(self):
        parser = load_oa3()
        health = [e for e in parser.endpoints if e.operation_id == "healthCheck"][0]
        assert not health.requires_auth

    def test_security_schemes(self):
        parser = load_oa3()
        schemes = parser.get_security_schemes()
        assert "bearerAuth" in schemes
        assert "apiKeyAuth" in schemes
        assert "basicAuth" in schemes

    def test_servers_extracted(self):
        parser = load_oa3()
        assert len(parser.servers) == 2
        assert parser.servers[0]["url"] == "https://api.example-corp.com/v2"


class TestParametersOA3:
    def test_query_params(self):
        parser = load_oa3()
        list_users = [e for e in parser.endpoints if e.operation_id == "listUsers"][0]
        query_names = {p.name for p in list_users.query_params}
        assert "page" in query_names
        assert "per_page" in query_names
        assert "role" in query_names

    def test_path_params_from_path_level(self):
        parser = load_oa3()
        get_user = [e for e in parser.endpoints if e.operation_id == "getUser"][0]
        path_param_names = {p.name for p in get_user.path_params}
        assert "user_id" in path_param_names

    def test_parameter_types(self):
        parser = load_oa3()
        list_users = [e for e in parser.endpoints if e.operation_id == "listUsers"][0]
        for p in list_users.parameters:
            assert isinstance(p, Parameter)
            assert p.location in ("query", "path", "header", "cookie")

    def test_parameter_enums(self):
        parser = load_oa3()
        list_users = [e for e in parser.endpoints if e.operation_id == "listUsers"][0]
        role_param = [p for p in list_users.query_params if p.name == "role"][0]
        assert role_param.enum == ["admin", "user", "moderator"]

    def test_parameter_examples(self):
        parser = load_oa3()
        list_users = [e for e in parser.endpoints if e.operation_id == "listUsers"][0]
        page_param = [p for p in list_users.query_params if p.name == "page"][0]
        assert page_param.example == 1

    def test_header_params(self):
        parser = load_oa3()
        search = [e for e in parser.endpoints if e.operation_id == "globalSearch"][0]
        header_names = {p.name for p in search.header_params}
        assert "X-Request-ID" in header_names

    def test_parameter_merge_no_duplicates(self):
        parser = load_oa3()
        get_user_orders = [e for e in parser.endpoints
                           if e.operation_id == "getUserOrders"][0]
        user_id_params = [p for p in get_user_orders.parameters
                          if p.name == "user_id"]
        assert len(user_id_params) == 1


class TestRequestBody:
    def test_login_body_schema(self):
        parser = load_oa3()
        login = [e for e in parser.endpoints if e.operation_id == "loginUser"][0]
        assert login.request_body
        schema = login.request_body.get("schema", {})
        assert "username" in schema.get("properties", {})
        assert "password" in schema.get("properties", {})

    def test_body_fields_property(self):
        parser = load_oa3()
        login = [e for e in parser.endpoints if e.operation_id == "loginUser"][0]
        assert "username" in login.body_fields
        assert "password" in login.body_fields

    def test_required_body_fields(self):
        parser = load_oa3()
        login = [e for e in parser.endpoints if e.operation_id == "loginUser"][0]
        assert "username" in login.required_body_fields
        assert "password" in login.required_body_fields

    def test_allof_composition(self):
        parser = load_oa3()
        create_user = [e for e in parser.endpoints
                       if e.operation_id == "createUser"][0]
        schema = create_user.request_body.get("schema", {})
        props = schema.get("properties", {})
        assert "username" in props
        assert "password" in props
        assert "email" in props
        assert "role" in props

    def test_no_body_on_get(self):
        parser = load_oa3()
        health = [e for e in parser.endpoints if e.operation_id == "healthCheck"][0]
        assert not health.request_body
        assert health.body_fields == []


class TestSwagger2:
    def test_endpoint_count(self):
        parser = load_sw2()
        assert len(parser.endpoints) == 5

    def test_base_path_prepended(self):
        parser = load_sw2()
        paths = {e.path for e in parser.endpoints}
        assert all(p.startswith("/api/v1") for p in paths)

    def test_swagger2_parameters(self):
        parser = load_sw2()
        list_pets = [e for e in parser.endpoints if e.operation_id == "listPets"][0]
        query_names = {p.name for p in list_pets.query_params}
        assert "limit" in query_names
        assert "species" in query_names

    def test_swagger2_enums(self):
        parser = load_sw2()
        list_pets = [e for e in parser.endpoints if e.operation_id == "listPets"][0]
        species = [p for p in list_pets.query_params if p.name == "species"][0]
        assert "dog" in species.enum
        assert "cat" in species.enum

    def test_swagger2_body_from_body_param(self):
        parser = load_sw2()
        create = [e for e in parser.endpoints if e.operation_id == "createPet"][0]
        assert create.request_body
        schema = create.request_body.get("schema", {})
        assert "name" in schema.get("properties", {})

    def test_swagger2_security(self):
        parser = load_sw2()
        schemes = parser.get_security_schemes()
        assert "Bearer" in schemes

    def test_swagger2_path_params(self):
        parser = load_sw2()
        get_pet = [e for e in parser.endpoints if e.operation_id == "getPet"][0]
        assert len(get_pet.path_params) == 1
        assert get_pet.path_params[0].name == "pet_id"


class TestQueryAPI:
    def test_get_endpoints_by_tag(self):
        parser = load_oa3()
        auth_eps = parser.get_endpoints_by_tag("auth")
        assert len(auth_eps) >= 2
        assert all("auth" in e.tags for e in auth_eps)

    def test_get_endpoints_by_method(self):
        parser = load_oa3()
        gets = parser.get_endpoints_by_method("GET")
        assert all(e.method == "GET" for e in gets)

    def test_get_authenticated_endpoints(self):
        parser = load_oa3()
        authed = parser.get_authenticated_endpoints()
        assert all(e.requires_auth for e in authed)

    def test_get_unauthenticated_endpoints(self):
        parser = load_oa3()
        unauthed = parser.get_unauthenticated_endpoints()
        assert all(not e.requires_auth for e in unauthed)
        assert len(unauthed) >= 1

    def test_get_spec_info(self):
        parser = load_oa3()
        info = parser.get_spec_info()
        assert info["title"] == "Example Corp API"
        assert info["total_endpoints"] == 13
        assert "bearerAuth" in info["security_schemes"]

    def test_generate_endpoint_list(self):
        parser = load_oa3()
        ep_list = parser.generate_endpoint_list()
        assert len(ep_list) == 13
        assert all("method" in e for e in ep_list)
        assert all("path" in e for e in ep_list)


class TestValidation:
    def test_validate_oa3(self):
        parser = load_oa3()
        issues = parser.validate()
        assert isinstance(issues, list)

    def test_validate_no_spec(self):
        p = SpecParser()
        issues = p.validate()
        assert "No spec loaded" in issues


class TestFactory:
    def test_from_endpoint_list_with_dicts(self):
        endpoints = [
            {"method": "GET", "path": "/api/test", "parameters": [
                {"name": "q", "in": "query", "required": True}
            ]},
            {"method": "POST", "path": "/api/test", "request_body": {
                "schema": {"properties": {"name": {"type": "string"}}}
            }},
        ]
        parser = SpecParser.from_endpoint_list(endpoints)
        assert len(parser.endpoints) == 2
        assert parser.endpoints[0].parameters[0].name == "q"

    def test_from_endpoint_list_with_parameter_objects(self):
        param = Parameter(name="id", location="path", required=True,
                          schema={"type": "integer"})
        endpoints = [
            {"method": "GET", "path": "/items/{id}", "parameters": [param]},
        ]
        parser = SpecParser.from_endpoint_list(endpoints)
        assert parser.endpoints[0].parameters[0] is param


class TestEndpointProperties:
    def test_path_params_property(self):
        ep = Endpoint(path="/users/{id}", method="GET", parameters=[
            Parameter(name="id", location="path", required=True),
            Parameter(name="q", location="query"),
        ])
        assert len(ep.path_params) == 1
        assert ep.path_params[0].name == "id"

    def test_requires_auth_true(self):
        ep = Endpoint(path="/x", method="GET", security=[{"bearer": []}])
        assert ep.requires_auth is True

    def test_requires_auth_false(self):
        ep = Endpoint(path="/x", method="GET")
        assert ep.requires_auth is False

    def test_body_fields(self):
        ep = Endpoint(path="/x", method="POST", request_body={
            "schema": {"properties": {"a": {}, "b": {}}, "required": ["a"]}
        })
        assert set(ep.body_fields) == {"a", "b"}
        assert ep.required_body_fields == ["a"]

    def test_repr(self):
        ep = Endpoint(path="/test", method="GET")
        assert "GET" in repr(ep)
        assert "/test" in repr(ep)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
