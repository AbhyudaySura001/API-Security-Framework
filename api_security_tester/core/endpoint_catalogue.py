"""
Endpoint Catalogue – centralised endpoint registry.

Stores all discovered endpoints, deduplicates them, supports filtering by
tag / method / auth requirement / path pattern, provides statistics, and
can merge endpoints from multiple sources (spec file + manual + live).

Week 1 Deliverable.
"""

import re
from typing import Optional, List, Dict, Callable
from collections import Counter

from api_security_tester.core.spec_parser import Endpoint, Parameter, SpecParser
from api_security_tester.utils.logger import log


class EndpointCatalogue:
    """
    Single source of truth for all endpoints known to a scan session.

    Endpoints are keyed by (method, normalised_path) so duplicates from
    different sources are merged rather than duplicated.
    """

    def __init__(self):
        self._endpoints: Dict[str, Endpoint] = {}   # key → Endpoint
        self._tags: set = set()
        self._sources: Dict[str, int] = Counter()    # source_label → count

    # ------------------------------------------------------------------
    # Key helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _key(endpoint: Endpoint) -> str:
        """Canonical key: METHOD /path (case-normalised method)."""
        return f"{endpoint.method.upper()} {endpoint.path}"

    # ------------------------------------------------------------------
    # Adding endpoints
    # ------------------------------------------------------------------

    def add(self, endpoint: Endpoint, source: str = "manual") -> bool:
        """
        Add a single endpoint to the catalogue.

        If an endpoint with the same method+path already exists the new one
        is *merged* (parameters, security, tags are combined).

        Returns True if the endpoint was new, False if it was merged.
        """
        key = self._key(endpoint)

        if key in self._endpoints:
            self._merge_into(self._endpoints[key], endpoint)
            self._sources[source] += 1
            return False

        self._endpoints[key] = endpoint
        self._tags.update(endpoint.tags)
        self._sources[source] += 1
        return True

    def add_many(self, endpoints: List[Endpoint], source: str = "spec") -> int:
        """Add a batch of endpoints. Returns count of *new* entries."""
        new = 0
        for ep in endpoints:
            if self.add(ep, source=source):
                new += 1
        return new

    def load_from_parser(self, parser: SpecParser, source: str = "spec") -> int:
        """Import all endpoints from a SpecParser instance."""
        return self.add_many(parser.get_endpoints(), source=source)

    # ------------------------------------------------------------------
    # Merging logic
    # ------------------------------------------------------------------

    @staticmethod
    def _merge_into(existing: Endpoint, incoming: Endpoint):
        """
        Merge *incoming* information into *existing* endpoint.

        - Parameters with the same (name, location) are kept from existing.
        - New parameters are appended.
        - Tags are unioned.
        - Security lists are merged (deduped by frozenset of keys).
        - If existing has no request_body but incoming does, adopt it.
        """
        # Merge parameters
        param_keys = {(p.name, p.location) for p in existing.parameters}
        for p in incoming.parameters:
            if (p.name, p.location) not in param_keys:
                existing.parameters.append(p)
                param_keys.add((p.name, p.location))

        # Merge tags
        tag_set = set(existing.tags)
        for t in incoming.tags:
            if t not in tag_set:
                existing.tags.append(t)
                tag_set.add(t)

        # Merge security (avoid exact duplicates)
        existing_sec_keys = {frozenset(s.keys()) for s in existing.security}
        for s in incoming.security:
            if frozenset(s.keys()) not in existing_sec_keys:
                existing.security.append(s)
                existing_sec_keys.add(frozenset(s.keys()))

        # Adopt request body if missing
        if not existing.request_body and incoming.request_body:
            existing.request_body = incoming.request_body

        # Adopt summary/description if missing
        if not existing.summary and incoming.summary:
            existing.summary = incoming.summary
        if not existing.description and incoming.description:
            existing.description = incoming.description

    # ------------------------------------------------------------------
    # Retrieval
    # ------------------------------------------------------------------

    @property
    def all(self) -> List[Endpoint]:
        """Return every endpoint in insertion order."""
        return list(self._endpoints.values())

    @property
    def size(self) -> int:
        return len(self._endpoints)

    def get(self, method: str, path: str) -> Optional[Endpoint]:
        """Look up a specific endpoint by method + path."""
        key = f"{method.upper()} {path}"
        return self._endpoints.get(key)

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def filter(
        self,
        method: Optional[str] = None,
        tag: Optional[str] = None,
        auth_required: Optional[bool] = None,
        path_pattern: Optional[str] = None,
        has_body: Optional[bool] = None,
        custom: Optional[Callable[[Endpoint], bool]] = None,
    ) -> List[Endpoint]:
        """
        Flexible filtering with combinable criteria.

        All provided criteria are ANDed together.

        Args:
            method:        HTTP method (case-insensitive)
            tag:           Endpoint must carry this tag
            auth_required: True → only authed; False → only public
            path_pattern:  Regex matched against the path
            has_body:      True → has request_body; False → no body
            custom:        Arbitrary predicate function

        Returns:
            List of matching endpoints.
        """
        results = list(self._endpoints.values())

        if method is not None:
            m = method.upper()
            results = [e for e in results if e.method == m]

        if tag is not None:
            results = [e for e in results if tag in e.tags]

        if auth_required is not None:
            results = [e for e in results if e.requires_auth == auth_required]

        if path_pattern is not None:
            regex = re.compile(path_pattern)
            results = [e for e in results if regex.search(e.path)]

        if has_body is not None:
            results = [e for e in results if bool(e.request_body) == has_body]

        if custom is not None:
            results = [e for e in results if custom(e)]

        return results

    def by_tag(self, tag: str) -> List[Endpoint]:
        """Shortcut: all endpoints with a given tag."""
        return self.filter(tag=tag)

    def by_method(self, method: str) -> List[Endpoint]:
        """Shortcut: all endpoints with a given HTTP method."""
        return self.filter(method=method)

    def authenticated(self) -> List[Endpoint]:
        """Shortcut: endpoints requiring authentication."""
        return self.filter(auth_required=True)

    def unauthenticated(self) -> List[Endpoint]:
        """Shortcut: public endpoints."""
        return self.filter(auth_required=False)

    def with_path_params(self) -> List[Endpoint]:
        """Endpoints that contain path parameters (e.g. /users/{id})."""
        return self.filter(custom=lambda e: len(e.path_params) > 0)

    def with_body(self) -> List[Endpoint]:
        """Endpoints that accept a request body."""
        return self.filter(has_body=True)

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def stats(self) -> dict:
        """Return summary statistics about the catalogue."""
        endpoints = self.all
        method_counts = Counter(e.method for e in endpoints)
        tag_counts = Counter(t for e in endpoints for t in e.tags)

        return {
            "total_endpoints": len(endpoints),
            "by_method": dict(method_counts),
            "by_tag": dict(tag_counts),
            "authenticated": sum(1 for e in endpoints if e.requires_auth),
            "unauthenticated": sum(1 for e in endpoints if not e.requires_auth),
            "with_request_body": sum(1 for e in endpoints if e.request_body),
            "with_path_params": sum(1 for e in endpoints if e.path_params),
            "sources": dict(self._sources),
            "known_tags": sorted(self._tags),
        }

    # ------------------------------------------------------------------
    # Removal
    # ------------------------------------------------------------------

    def remove(self, method: str, path: str) -> bool:
        """Remove a specific endpoint. Returns True if it existed."""
        key = f"{method.upper()} {path}"
        if key in self._endpoints:
            del self._endpoints[key]
            return True
        return False

    def clear(self):
        """Reset the catalogue."""
        self._endpoints.clear()
        self._tags.clear()
        self._sources.clear()

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def to_list(self) -> list:
        """Export as a list of simplified dicts (for JSON serialisation)."""
        return [
            {
                "method": e.method,
                "path": e.path,
                "operation_id": e.operation_id,
                "requires_auth": e.requires_auth,
                "tags": e.tags,
                "params": [{"name": p.name, "in": p.location, "required": p.required}
                           for p in e.parameters],
                "body_fields": e.body_fields,
            }
            for e in self._endpoints.values()
        ]

    def __len__(self):
        return len(self._endpoints)

    def __contains__(self, endpoint: Endpoint) -> bool:
        return self._key(endpoint) in self._endpoints

    def __iter__(self):
        return iter(self._endpoints.values())

    def __repr__(self):
        return f"<EndpointCatalogue: {len(self._endpoints)} endpoints>"
