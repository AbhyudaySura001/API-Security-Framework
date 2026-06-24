"""
Request Builder – converts Endpoint objects into executable HTTP requests.

Given an Endpoint and optional overrides, produces a complete request dict
with path parameters filled, query parameters set, body generated from
schema, and auth headers injected.

Week 1 Deliverable.
"""

import re
import random
import string
from typing import Optional, Dict, Any, List
from copy import deepcopy

from api_security_tester.core.spec_parser import Endpoint, Parameter
from api_security_tester.utils.logger import log


class RequestBuilder:
    """
    Builds ready-to-send request dicts from Endpoint metadata.

    Usage:
        builder = RequestBuilder(base_url="http://localhost:5000")
        builder.set_auth(token="eyJ...")

        req = builder.build(endpoint)
        # req = {"method": "GET", "url": "http://...", "headers": {...},
        #        "params": {...}, "json_body": {...}}

        # Then pass to HTTPClient:
        # client.request(**req)
    """

    def __init__(self, base_url: str = "", auth_token: str = "",
                 default_headers: Optional[Dict[str, str]] = None):
        self.base_url = base_url.rstrip("/")
        self.auth_token = auth_token
        self.default_headers = default_headers or {}
        self._path_overrides: Dict[str, Any] = {}
        self._query_overrides: Dict[str, Any] = {}
        self._header_overrides: Dict[str, str] = {}
        self._body_overrides: Dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def set_auth(self, token: str = "", api_key: str = "",
                 basic_user: str = "", basic_pass: str = ""):
        """Configure authentication for built requests."""
        if token:
            self.auth_token = token
            self.default_headers["Authorization"] = f"Bearer {token}"
        if api_key:
            self.default_headers["X-API-Key"] = api_key
        if basic_user:
            import base64
            creds = base64.b64encode(
                f"{basic_user}:{basic_pass}".encode()
            ).decode()
            self.default_headers["Authorization"] = f"Basic {creds}"

    def clear_auth(self):
        """Remove all auth headers (for unauthenticated testing)."""
        self.auth_token = ""
        self.default_headers.pop("Authorization", None)
        self.default_headers.pop("X-API-Key", None)

    def set_path_overrides(self, overrides: Dict[str, Any]):
        """Set values for path parameters (e.g. {"user_id": 42})."""
        self._path_overrides = overrides

    def set_query_overrides(self, overrides: Dict[str, Any]):
        """Set/override specific query parameter values."""
        self._query_overrides = overrides

    def set_header_overrides(self, overrides: Dict[str, str]):
        """Set/override specific header values."""
        self._header_overrides = overrides

    def set_body_overrides(self, overrides: Dict[str, Any]):
        """Set/override specific body field values."""
        self._body_overrides = overrides

    def clear_overrides(self):
        """Reset all parameter overrides."""
        self._path_overrides.clear()
        self._query_overrides.clear()
        self._header_overrides.clear()
        self._body_overrides.clear()

    # ------------------------------------------------------------------
    # Main build method
    # ------------------------------------------------------------------

    def build(self, endpoint: Endpoint,
              path_params: Optional[Dict[str, Any]] = None,
              query_params: Optional[Dict[str, Any]] = None,
              headers: Optional[Dict[str, str]] = None,
              body: Optional[Dict[str, Any]] = None,
              include_auth: bool = True,
              include_optional: bool = True) -> dict:
        """
        Build a complete request dict from an Endpoint.

        Args:
            endpoint:         The Endpoint to build a request for.
            path_params:      Explicit path parameter values (overrides auto-gen).
            query_params:     Explicit query parameter values (overrides auto-gen).
            headers:          Extra headers to include.
            body:             Explicit request body (overrides auto-gen from schema).
            include_auth:     Whether to include auth headers (default True).
            include_optional: Whether to include optional query params.

        Returns:
            Dict with keys: method, path, url, headers, params, json_body.
            Pass directly to HTTPClient.request() via **req.
        """
        # 1. Build path with parameters substituted
        resolved_path = self._resolve_path(endpoint, path_params)

        # 2. Build URL
        url = f"{self.base_url}{resolved_path}" if self.base_url else resolved_path

        # 3. Build query parameters
        query = self._build_query_params(endpoint, query_params, include_optional)

        # 4. Build headers
        req_headers = self._build_headers(endpoint, headers, include_auth)

        # 5. Build body
        json_body = self._build_body(endpoint, body)

        return {
            "method": endpoint.method,
            "path": resolved_path,
            "url": url,
            "headers": req_headers,
            "params": query if query else None,
            "json_body": json_body,
        }

    def build_many(self, endpoints: List[Endpoint], **kwargs) -> List[dict]:
        """Build requests for a list of endpoints."""
        return [self.build(ep, **kwargs) for ep in endpoints]

    # ------------------------------------------------------------------
    # Path resolution
    # ------------------------------------------------------------------

    def _resolve_path(self, endpoint: Endpoint,
                      explicit: Optional[Dict[str, Any]] = None) -> str:
        """
        Replace {param} placeholders in the path with actual values.

        Priority: explicit > instance overrides > example > auto-generated.
        """
        path = endpoint.path
        path_vars = re.findall(r'\{(\w+)\}', path)

        if not path_vars:
            return path

        # Build lookup: merge overrides + explicit (explicit wins)
        lookup = dict(self._path_overrides)
        if explicit:
            lookup.update(explicit)

        for var in path_vars:
            if var in lookup:
                path = path.replace(f"{{{var}}}", str(lookup[var]))
                continue

            # Try to find the parameter definition
            param = self._find_param(endpoint, var, "path")
            if param:
                value = self._generate_value(param)
                path = path.replace(f"{{{var}}}", str(value))
            else:
                # Fallback: use a generic test value
                path = path.replace(f"{{{var}}}", "1")

        return path

    # ------------------------------------------------------------------
    # Query parameters
    # ------------------------------------------------------------------

    def _build_query_params(self, endpoint: Endpoint,
                            explicit: Optional[Dict[str, Any]] = None,
                            include_optional: bool = True) -> dict:
        """Build query parameter dict from endpoint definition."""
        params = {}

        for p in endpoint.query_params:
            if not p.required and not include_optional:
                continue

            # Check explicit overrides first
            if explicit and p.name in explicit:
                params[p.name] = explicit[p.name]
            elif p.name in self._query_overrides:
                params[p.name] = self._query_overrides[p.name]
            else:
                params[p.name] = self._generate_value(p)

        # Add any extra explicit params not in the spec
        if explicit:
            for k, v in explicit.items():
                if k not in params:
                    params[k] = v

        return params

    # ------------------------------------------------------------------
    # Headers
    # ------------------------------------------------------------------

    def _build_headers(self, endpoint: Endpoint,
                       explicit: Optional[Dict[str, str]] = None,
                       include_auth: bool = True) -> dict:
        """Build request headers."""
        headers = {}

        # Default headers
        if include_auth:
            headers.update(self.default_headers)
        else:
            # Include non-auth default headers only
            for k, v in self.default_headers.items():
                if k.lower() not in ("authorization", "x-api-key"):
                    headers[k] = v

        # Spec-defined header parameters
        for p in endpoint.header_params:
            if p.name.lower() in ("authorization", "x-api-key", "content-type"):
                continue  # Skip auth/content headers, handled separately

            if p.name in self._header_overrides:
                headers[p.name] = self._header_overrides[p.name]
            else:
                headers[p.name] = str(self._generate_value(p))

        # Instance-level overrides
        headers.update(self._header_overrides)

        # Explicit overrides (highest priority)
        if explicit:
            headers.update(explicit)

        return headers

    # ------------------------------------------------------------------
    # Request body
    # ------------------------------------------------------------------

    def _build_body(self, endpoint: Endpoint,
                    explicit: Optional[Dict[str, Any]] = None) -> Optional[dict]:
        """Build JSON request body from schema or explicit data."""
        if explicit is not None:
            # Merge explicit with any instance-level overrides
            merged = dict(explicit)
            merged.update(self._body_overrides)
            return merged

        if not endpoint.request_body:
            return None

        schema = endpoint.request_body.get("schema", {})
        if not schema:
            return None

        body = self._generate_from_schema(schema)

        # Apply instance-level overrides
        if self._body_overrides and isinstance(body, dict):
            body.update(self._body_overrides)

        return body

    def _generate_from_schema(self, schema: dict) -> Any:
        """
        Generate sample data from a JSON Schema definition.

        Handles: objects with properties, arrays, primitive types,
        enums, examples, format hints, and constraints.
        """
        if not isinstance(schema, dict):
            return None

        schema_type = schema.get("type", "object")

        # Use example if available
        if "example" in schema:
            return deepcopy(schema["example"])

        # Enum: pick first value
        if "enum" in schema:
            return schema["enum"][0]

        if schema_type == "object":
            properties = schema.get("properties", {})
            required = set(schema.get("required", []))
            obj = {}
            for name, prop_schema in properties.items():
                obj[name] = self._generate_from_schema(prop_schema)
            return obj

        if schema_type == "array":
            items = schema.get("items", {"type": "string"})
            return [self._generate_from_schema(items)]

        if schema_type == "string":
            return self._generate_string(schema)

        if schema_type == "integer":
            return self._generate_integer(schema)

        if schema_type == "number":
            return self._generate_number(schema)

        if schema_type == "boolean":
            return True

        return "test_value"

    # ------------------------------------------------------------------
    # Value generators
    # ------------------------------------------------------------------

    def _generate_value(self, param: Parameter) -> Any:
        """Generate a test value for a Parameter."""
        # Use example if available
        if param.example is not None:
            return param.example

        # Use first enum value
        if param.enum:
            return param.enum[0]

        # Generate from schema
        return self._generate_from_schema(param.schema)

    def _generate_string(self, schema: dict) -> str:
        """Generate a string based on format hints."""
        fmt = schema.get("format", "")

        format_map = {
            "email": "test@example.com",
            "date": "2025-01-15",
            "date-time": "2025-01-15T12:00:00Z",
            "uri": "https://example.com",
            "url": "https://example.com",
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "ipv4": "192.168.1.1",
            "ipv6": "::1",
            "hostname": "test.example.com",
            "password": "TestP@ss123",
            "byte": "dGVzdA==",
            "binary": "0101",
        }

        if fmt in format_map:
            return format_map[fmt]

        # Respect maxLength constraint
        max_len = schema.get("maxLength", 50)
        return "test_string"[:max_len]

    def _generate_integer(self, schema: dict) -> int:
        """Generate an integer respecting constraints."""
        minimum = schema.get("minimum", 1)
        maximum = schema.get("maximum", 100)
        default = schema.get("default")

        if default is not None:
            return default

        # Return a value in the valid range
        return max(minimum, min(1, maximum))

    def _generate_number(self, schema: dict) -> float:
        """Generate a float respecting constraints."""
        minimum = schema.get("minimum", 0.0)
        maximum = schema.get("maximum", 100.0)
        default = schema.get("default")

        if default is not None:
            return default

        return float(max(minimum, min(1.0, maximum)))

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _find_param(endpoint: Endpoint, name: str,
                    location: str) -> Optional[Parameter]:
        """Find a parameter by name and location."""
        for p in endpoint.parameters:
            if p.name == name and p.location == location:
                return p
        return None

    # ------------------------------------------------------------------
    # Attack-focused builders
    # ------------------------------------------------------------------

    def build_without_auth(self, endpoint: Endpoint, **kwargs) -> dict:
        """Build a request with authentication deliberately stripped."""
        return self.build(endpoint, include_auth=False, **kwargs)

    def build_with_tampered_token(self, endpoint: Endpoint,
                                  tampered_token: str, **kwargs) -> dict:
        """Build a request with a specific (tampered) auth token."""
        req = self.build(endpoint, **kwargs)
        req["headers"]["Authorization"] = f"Bearer {tampered_token}"
        return req

    def build_with_different_id(self, endpoint: Endpoint,
                                param_name: str, value: Any,
                                **kwargs) -> dict:
        """Build a request with a different ID value (for IDOR testing)."""
        path_params = kwargs.pop("path_params", {})
        path_params[param_name] = value
        return self.build(endpoint, path_params=path_params, **kwargs)

    def build_with_payload(self, endpoint: Endpoint, param_name: str,
                           payload: str, inject_in: str = "query",
                           **kwargs) -> dict:
        """
        Build a request with an attack payload injected into a specific
        parameter (for fuzzing / injection testing).

        inject_in: "query", "path", "body", "header"
        """
        if inject_in == "query":
            query = kwargs.pop("query_params", {})
            query[param_name] = payload
            return self.build(endpoint, query_params=query, **kwargs)

        elif inject_in == "path":
            path_p = kwargs.pop("path_params", {})
            path_p[param_name] = payload
            return self.build(endpoint, path_params=path_p, **kwargs)

        elif inject_in == "body":
            body = kwargs.pop("body", {})
            body[param_name] = payload
            return self.build(endpoint, body=body, **kwargs)

        elif inject_in == "header":
            headers = kwargs.pop("headers", {})
            headers[param_name] = payload
            return self.build(endpoint, headers=headers, **kwargs)

        return self.build(endpoint, **kwargs)

    def __repr__(self):
        return f"<RequestBuilder base_url={self.base_url!r}>"
