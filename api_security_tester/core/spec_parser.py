"""
OpenAPI 3.x / Swagger 2.x Specification Parser.

Extracts endpoints, parameters, schemas, and security requirements from API
specification files. Supports JSON and YAML formats, recursive $ref resolution,
and allOf/oneOf/anyOf schema composition.

Week 1 Deliverable: Enhanced spec_parser module.
"""

import json
import os
import re
import copy
import requests as http_requests
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, field

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

from api_security_tester.utils.logger import log


# ---------------------------------------------------------------------------
# Data Model
# ---------------------------------------------------------------------------

@dataclass
class Parameter:
    """Represents a single API parameter (query, path, header, or cookie)."""
    name: str
    location: str           # "query", "path", "header", "cookie"
    required: bool = False
    schema: dict = field(default_factory=dict)
    example: Any = None
    enum: list = field(default_factory=list)
    description: str = ""

    def __repr__(self):
        return f"<Param {self.location}:{self.name}>"


@dataclass
class Endpoint:
    """Represents a single API endpoint extracted from the spec."""
    path: str
    method: str
    operation_id: str = ""
    summary: str = ""
    description: str = ""
    parameters: List[Parameter] = field(default_factory=list)
    request_body: dict = field(default_factory=dict)
    responses: dict = field(default_factory=dict)
    security: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    deprecated: bool = False

    def __repr__(self):
        return f"<Endpoint {self.method.upper()} {self.path}>"

    @property
    def path_params(self) -> List[Parameter]:
        """Return only path parameters."""
        return [p for p in self.parameters if p.location == "path"]

    @property
    def query_params(self) -> List[Parameter]:
        """Return only query parameters."""
        return [p for p in self.parameters if p.location == "query"]

    @property
    def header_params(self) -> List[Parameter]:
        """Return only header parameters."""
        return [p for p in self.parameters if p.location == "header"]

    @property
    def requires_auth(self) -> bool:
        """Check if this endpoint declares security requirements."""
        return len(self.security) > 0

    @property
    def body_fields(self) -> list:
        """Extract field names from the request body schema."""
        if not self.request_body:
            return []
        schema = self.request_body.get("schema", {})
        return list(schema.get("properties", {}).keys())

    @property
    def required_body_fields(self) -> list:
        """Extract required field names from the request body schema."""
        if not self.request_body:
            return []
        schema = self.request_body.get("schema", {})
        return schema.get("required", [])


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class SpecParser:
    """
    Parses OpenAPI 3.x and Swagger 2.x specifications to extract testable
    endpoints with their parameters, schemas, and security requirements.
    """

    MAX_REF_DEPTH = 20

    def __init__(self):
        self.spec: Dict[str, Any] = {}
        self.endpoints: List[Endpoint] = []
        self.base_path: str = ""
        self.security_schemes: Dict[str, Any] = {}
        self.global_security: list = []
        self.spec_version: str = ""
        self.servers: list = []
        self._ref_cache: Dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def load(self, spec_path: str) -> bool:
        """Load and parse an API specification from a file (JSON or YAML)."""
        if not spec_path:
            log.error("No spec path provided")
            return False

        if not os.path.exists(spec_path):
            log.error(f"Spec file not found: {spec_path}")
            return False

        try:
            with open(spec_path, "r", encoding="utf-8") as f:
                raw = f.read()

            self.spec = self._parse_raw(raw, spec_path)
            return self._process_spec()

        except Exception as e:
            log.error(f"Failed to load spec from {spec_path}: {e}")
            return False

    def load_from_url(self, url: str, timeout: int = 15, verify_ssl: bool = False) -> bool:
        """Load and parse an API specification from a URL."""
        try:
            log.info(f"Fetching spec from {url}")
            resp = http_requests.get(url, timeout=timeout, verify=verify_ssl)
            resp.raise_for_status()

            self.spec = self._parse_raw(resp.text, url)
            return self._process_spec()

        except http_requests.RequestException as e:
            log.error(f"Failed to fetch spec from {url}: {e}")
            return False
        except Exception as e:
            log.error(f"Failed to parse spec from {url}: {e}")
            return False

    def load_from_dict(self, spec_dict: dict) -> bool:
        """Load and parse a spec from an already-parsed dictionary."""
        self.spec = spec_dict
        return self._process_spec()

    def _parse_raw(self, raw_text: str, source: str) -> dict:
        """Parse raw text as JSON first, then fall back to YAML."""
        try:
            return json.loads(raw_text)
        except json.JSONDecodeError:
            pass

        if HAS_YAML:
            try:
                return yaml.safe_load(raw_text)
            except yaml.YAMLError as e:
                raise ValueError(f"Failed to parse as JSON or YAML: {e}")
        else:
            raise ValueError(
                f"File {source} is not valid JSON and PyYAML is not installed "
                f"for YAML support. Install with: pip install pyyaml"
            )

    def _process_spec(self) -> bool:
        """Detect spec version and dispatch to the correct parser."""
        self._ref_cache.clear()
        self.endpoints.clear()

        if not isinstance(self.spec, dict):
            log.error("Spec must be a JSON/YAML object (dict)")
            return False

        if "openapi" in self.spec:
            self.spec_version = self.spec["openapi"]
            if not self.spec_version.startswith("3."):
                log.warning(f"Untested OpenAPI version: {self.spec_version}")
            self._parse_openapi3()

        elif "swagger" in self.spec:
            self.spec_version = self.spec["swagger"]
            self._parse_swagger2()

        else:
            log.error("Unknown spec format: missing 'openapi' or 'swagger' key")
            return False

        log.info(
            f"Parsed spec v{self.spec_version}: "
            f"{len(self.endpoints)} endpoints, "
            f"{len(self.security_schemes)} security schemes"
        )
        return True

    # ------------------------------------------------------------------
    # OpenAPI 3.x Parser
    # ------------------------------------------------------------------

    def _parse_openapi3(self):
        """Parse OpenAPI 3.x specification."""
        self.servers = self.spec.get("servers", [])

        components = self.spec.get("components", {})
        self.security_schemes = components.get("securitySchemes", {})
        self.global_security = self.spec.get("security", [])

        paths = self.spec.get("paths", {})
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            path_level_params = self._parse_parameters(
                path_item.get("parameters", [])
            )

            for method in ("get", "post", "put", "patch", "delete", "head", "options"):
                if method not in path_item:
                    continue

                operation = path_item[method]
                if not isinstance(operation, dict):
                    continue

                op_params = self._parse_parameters(
                    operation.get("parameters", [])
                )
                merged_params = self._merge_parameters(path_level_params, op_params)

                req_body = self._parse_request_body_v3(
                    operation.get("requestBody", {})
                )

                security = operation.get("security", self.global_security)

                endpoint = Endpoint(
                    path=path,
                    method=method.upper(),
                    operation_id=operation.get("operationId", ""),
                    summary=operation.get("summary", ""),
                    description=operation.get("description", ""),
                    parameters=merged_params,
                    request_body=req_body,
                    responses=operation.get("responses", {}),
                    security=security,
                    tags=operation.get("tags", []),
                    deprecated=operation.get("deprecated", False),
                )
                self.endpoints.append(endpoint)

    def _parse_request_body_v3(self, req_body_raw: dict) -> dict:
        """Parse an OpenAPI 3.x requestBody object."""
        if not req_body_raw:
            return {}

        req_body_raw = self._resolve_ref(req_body_raw)

        content = req_body_raw.get("content", {})
        if not content:
            return {}

        if "application/json" in content:
            media_type = "application/json"
        else:
            media_type = next(iter(content))

        schema_info = content[media_type]
        schema = self._resolve_ref(schema_info.get("schema", {}))
        schema = self._resolve_composition(schema)

        return {
            "media_type": media_type,
            "schema": schema,
            "required": req_body_raw.get("required", False),
        }

    # ------------------------------------------------------------------
    # Swagger 2.x Parser
    # ------------------------------------------------------------------

    def _parse_swagger2(self):
        """Parse Swagger 2.x specification."""
        self.base_path = self.spec.get("basePath", "")
        self.security_schemes = self.spec.get("securityDefinitions", {})
        self.global_security = self.spec.get("security", [])

        paths = self.spec.get("paths", {})
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            full_path = self.base_path + path

            path_level_params = self._parse_parameters_v2(
                path_item.get("parameters", [])
            )

            for method in ("get", "post", "put", "patch", "delete", "head", "options"):
                if method not in path_item:
                    continue

                operation = path_item[method]
                if not isinstance(operation, dict):
                    continue

                raw_params = operation.get("parameters", [])
                req_body = {}
                op_params_list = []

                for param in raw_params:
                    param = self._resolve_ref(param)
                    if param.get("in") == "body":
                        schema = self._resolve_ref(param.get("schema", {}))
                        schema = self._resolve_composition(schema)
                        req_body = {
                            "media_type": "application/json",
                            "schema": schema,
                            "required": param.get("required", False),
                        }
                    else:
                        op_params_list.append(param)

                op_params = self._parse_parameters_v2(op_params_list)
                merged_params = self._merge_parameters(path_level_params, op_params)

                security = operation.get("security", self.global_security)

                endpoint = Endpoint(
                    path=full_path,
                    method=method.upper(),
                    operation_id=operation.get("operationId", ""),
                    summary=operation.get("summary", ""),
                    description=operation.get("description", ""),
                    parameters=merged_params,
                    request_body=req_body,
                    responses=operation.get("responses", {}),
                    security=security,
                    tags=operation.get("tags", []),
                    deprecated=operation.get("deprecated", False),
                )
                self.endpoints.append(endpoint)

    def _parse_parameters_v2(self, raw_params: list) -> List[Parameter]:
        """Parse Swagger 2.x style parameters (type instead of schema)."""
        params = []
        for p in raw_params:
            p = self._resolve_ref(p)
            if p.get("in") == "body":
                continue

            schema = {"type": p.get("type", "string")}
            if "format" in p:
                schema["format"] = p["format"]
            if "default" in p:
                schema["default"] = p["default"]
            if "minimum" in p:
                schema["minimum"] = p["minimum"]
            if "maximum" in p:
                schema["maximum"] = p["maximum"]

            params.append(Parameter(
                name=p.get("name", ""),
                location=p.get("in", "query"),
                required=p.get("required", False),
                schema=schema,
                example=p.get("example") or p.get("x-example"),
                enum=p.get("enum", []),
                description=p.get("description", ""),
            ))
        return params

    # ------------------------------------------------------------------
    # Shared Helpers
    # ------------------------------------------------------------------

    def _parse_parameters(self, raw_params: list) -> List[Parameter]:
        """Parse OpenAPI 3.x parameters into Parameter objects."""
        params = []
        for p in raw_params:
            p = self._resolve_ref(p)

            schema = self._resolve_ref(p.get("schema", {}))
            example = p.get("example") or schema.get("example")
            enum = schema.get("enum", [])

            params.append(Parameter(
                name=p.get("name", ""),
                location=p.get("in", "query"),
                required=p.get("required", False),
                schema=schema,
                example=example,
                enum=enum,
                description=p.get("description", ""),
            ))
        return params

    def _merge_parameters(self, path_params: List[Parameter],
                          op_params: List[Parameter]) -> List[Parameter]:
        """
        Merge path-level and operation-level parameters.
        Operation-level parameters override path-level ones with the
        same name and location (per OpenAPI spec).
        """
        merged = {(p.name, p.location): p for p in path_params}
        for p in op_params:
            merged[(p.name, p.location)] = p
        return list(merged.values())

    def _resolve_ref(self, obj: Any, depth: int = 0) -> Any:
        """
        Recursively resolve $ref references in the spec.
        Handles nested $ref chains up to MAX_REF_DEPTH.
        """
        if not isinstance(obj, dict) or "$ref" not in obj:
            return obj

        if depth > self.MAX_REF_DEPTH:
            log.warning(f"Max $ref depth ({self.MAX_REF_DEPTH}) reached, stopping resolution")
            return obj

        ref_path = obj["$ref"]

        if ref_path in self._ref_cache:
            return self._ref_cache[ref_path]

        if ref_path.startswith("#/"):
            parts = ref_path[2:].split("/")
            resolved = self.spec
            for part in parts:
                if isinstance(resolved, dict):
                    resolved = resolved.get(part, {})
                else:
                    log.warning(f"Cannot resolve $ref path: {ref_path}")
                    return obj

            resolved = copy.deepcopy(resolved)
            if isinstance(resolved, dict) and "$ref" in resolved:
                resolved = self._resolve_ref(resolved, depth + 1)

            self._ref_cache[ref_path] = resolved
            return resolved

        log.warning(f"External $ref not supported: {ref_path}")
        return obj

    def _resolve_composition(self, schema: dict) -> dict:
        """
        Resolve allOf/oneOf/anyOf composition keywords.
        For allOf: merges all sub-schemas properties and required fields.
        For oneOf/anyOf: takes the first sub-schema (best-effort for testing).
        """
        if not isinstance(schema, dict):
            return schema

        if "allOf" in schema:
            merged = {"type": "object", "properties": {}, "required": []}
            for sub in schema["allOf"]:
                resolved = self._resolve_ref(sub)
                resolved = self._resolve_composition(resolved)
                if isinstance(resolved, dict):
                    merged["properties"].update(resolved.get("properties", {}))
                    merged["required"].extend(resolved.get("required", []))
            for k, v in schema.items():
                if k != "allOf" and k not in merged:
                    merged[k] = v
            return merged

        if "oneOf" in schema or "anyOf" in schema:
            alternatives = schema.get("oneOf") or schema.get("anyOf", [])
            if alternatives:
                first = self._resolve_ref(alternatives[0])
                return self._resolve_composition(first)

        return schema

    # ------------------------------------------------------------------
    # Query API
    # ------------------------------------------------------------------

    def get_endpoints(self) -> List[Endpoint]:
        """Return all parsed endpoints."""
        return self.endpoints

    def get_endpoints_by_tag(self, tag: str) -> List[Endpoint]:
        """Filter endpoints by tag."""
        return [e for e in self.endpoints if tag in e.tags]

    def get_endpoints_by_method(self, method: str) -> List[Endpoint]:
        """Filter endpoints by HTTP method."""
        return [e for e in self.endpoints if e.method == method.upper()]

    def get_authenticated_endpoints(self) -> List[Endpoint]:
        """Return endpoints that require authentication."""
        return [e for e in self.endpoints if e.requires_auth]

    def get_unauthenticated_endpoints(self) -> List[Endpoint]:
        """Return endpoints that do NOT require authentication."""
        return [e for e in self.endpoints if not e.requires_auth]

    def get_security_schemes(self) -> Dict[str, Any]:
        """Return all security scheme definitions."""
        return self.security_schemes

    def get_spec_info(self) -> dict:
        """Return metadata about the loaded spec."""
        info = self.spec.get("info", {})
        return {
            "title": info.get("title", "Unknown"),
            "version": info.get("version", "Unknown"),
            "spec_format": f"OpenAPI {self.spec_version}" if "openapi" in self.spec
                           else f"Swagger {self.spec_version}",
            "total_endpoints": len(self.endpoints),
            "total_paths": len(self.spec.get("paths", {})),
            "security_schemes": list(self.security_schemes.keys()),
            "servers": self.servers,
        }

    def generate_endpoint_list(self) -> list:
        """Generate a simplified endpoint list (for display/export)."""
        return [
            {
                "method": e.method,
                "path": e.path,
                "operation_id": e.operation_id,
                "requires_auth": e.requires_auth,
                "tags": e.tags,
                "params": [p.name for p in e.parameters],
                "body_fields": e.body_fields,
            }
            for e in self.endpoints
        ]

    # ------------------------------------------------------------------
    # Factory Methods
    # ------------------------------------------------------------------

    @staticmethod
    def from_endpoint_list(endpoints: list) -> "SpecParser":
        """
        Create a SpecParser from a manual list of endpoint dicts.
        Format: [{"method": "GET", "path": "/api/users", "parameters": [...], ...}]
        """
        parser = SpecParser()
        for ep in endpoints:
            params = []
            for p in ep.get("parameters", []):
                if isinstance(p, Parameter):
                    params.append(p)
                elif isinstance(p, dict):
                    params.append(Parameter(
                        name=p.get("name", ""),
                        location=p.get("in", "query"),
                        required=p.get("required", False),
                        schema=p.get("schema", {}),
                        example=p.get("example"),
                        enum=p.get("enum", []),
                    ))

            endpoint = Endpoint(
                path=ep.get("path", ""),
                method=ep.get("method", "GET").upper(),
                operation_id=ep.get("operation_id", ""),
                parameters=params,
                request_body=ep.get("request_body", {}),
                security=ep.get("security", []),
                tags=ep.get("tags", []),
            )
            parser.endpoints.append(endpoint)

        log.info(f"Loaded {len(parser.endpoints)} endpoints from manual list")
        return parser

    def validate(self) -> List[str]:
        """
        Validate the loaded spec and return a list of issues found.
        Does not block parsing; just reports problems.
        """
        issues = []

        if not self.spec:
            issues.append("No spec loaded")
            return issues

        paths = self.spec.get("paths", {})
        if not paths:
            issues.append("Spec has no paths defined")

        for ep in self.endpoints:
            if not ep.operation_id:
                issues.append(f"{ep.method} {ep.path}: missing operationId")

            path_vars = set(re.findall(r'\{(\w+)\}', ep.path))
            declared_path_params = {p.name for p in ep.path_params}
            missing = path_vars - declared_path_params
            if missing:
                issues.append(
                    f"{ep.method} {ep.path}: path variables {missing} "
                    f"not declared in parameters"
                )

        return issues
