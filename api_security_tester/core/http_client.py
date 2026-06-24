"""
HTTP client wrapper for API security testing.
Handles authentication, request building, and response capture.
"""

import time
import json
import hashlib
import requests
import urllib3
from typing import Optional
from dataclasses import dataclass, field
from collections import OrderedDict

from api_security_tester.utils.logger import log

# Suppress SSL warnings for testing against self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class RequestRecord:
    """Captures full request/response for evidence in reports."""
    method: str
    url: str
    headers: dict
    body: Optional[str]
    status_code: int
    response_headers: dict
    response_body: str
    elapsed_ms: float
    timestamp: str = ""

    def to_dict(self):
        return {
            "method": self.method,
            "url": self.url,
            "headers": {k: v for k, v in self.headers.items() if k.lower() != "cookie"},
            "body": self.body,
            "status_code": self.status_code,
            "response_headers": dict(self.response_headers),
            "response_body": self.response_body[:2000],  # Truncate large responses
            "elapsed_ms": self.elapsed_ms,
            "timestamp": self.timestamp,
        }


class HTTPClient:
    """
    Configurable HTTP client for API security testing.
    Manages sessions, auth tokens, and request/response logging.
    """

    def __init__(self, config: dict):
        self.config = config
        self.base_url = config["target"]["base_url"].rstrip("/")
        self.session = requests.Session()
        self.token = config["target"]["auth"].get("token", "")
        self.request_history = []

        # Apply general settings
        general = config.get("general", {})
        self.timeout = general.get("timeout", 15)
        self.delay = general.get("delay_between_requests", 0.1)
        self.verify_ssl = general.get("verify_ssl", False)
        self.verbose = general.get("verbose", True)

        self.session.headers.update({
            "User-Agent": general.get("user_agent", "API-Security-Tester/1.0"),
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

        # Connection pooling — increase pool size for parallel scanning
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=10,
            pool_maxsize=20,
            max_retries=requests.adapters.Retry(total=2, backoff_factor=0.3),
        )
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        # Request deduplication cache (LRU, max 200 entries)
        self._dedup_cache = OrderedDict()
        self._dedup_max = 200
        self._dedup_enabled = general.get("deduplicate_requests", False)

        # Progress tracking
        self._total_requests = 0
        self._failed_requests = 0
        self._cached_requests = 0

    def authenticate(self) -> bool:
        """Attempt to authenticate and obtain a token."""
        auth_config = self.config["target"]["auth"]
        auth_type = auth_config.get("type", "none")

        if auth_type == "none":
            log.info("No authentication configured")
            return True

        if self.token:
            self._set_auth_header(self.token)
            log.info("Using pre-configured token")
            return True

        if auth_type in ("jwt", "bearer"):
            return self._login_for_token(auth_config)
        elif auth_type == "basic":
            self.session.auth = (
                auth_config.get("username", ""),
                auth_config.get("password", "")
            )
            log.info("Basic auth configured")
            return True
        elif auth_type == "apikey":
            self.session.headers["X-API-Key"] = auth_config.get("token", "")
            log.info("API key configured")
            return True

        return False

    def _login_for_token(self, auth_config: dict) -> bool:
        """Login to get a JWT/bearer token."""
        login_url = f"{self.base_url}{auth_config.get('login_endpoint', '/api/auth/login')}"
        credentials = {
            "username": auth_config.get("username", ""),
            "password": auth_config.get("password", ""),
        }

        try:
            log.info(f"Authenticating at {login_url}")
            resp = self.session.post(
                login_url,
                json=credentials,
                timeout=self.timeout,
                verify=self.verify_ssl,
            )

            if resp.status_code == 200:
                data = resp.json()
                token_field = auth_config.get("token_field", "token")
                self.token = data.get(token_field, "")

                if self.token:
                    self._set_auth_header(self.token)
                    log.info("Authentication successful, token obtained")
                    return True

            log.error(f"Authentication failed: {resp.status_code}")
            return False

        except Exception as e:
            log.error(f"Authentication error: {e}")
            return False

    def _set_auth_header(self, token: str):
        """Set the Authorization header with the token."""
        self.session.headers["Authorization"] = f"Bearer {token}"

    def _make_cache_key(self, method: str, url: str, headers: dict,
                        json_body=None, raw_body: str = None) -> str:
        """Build a hash key for request deduplication."""
        parts = f"{method}|{url}|{json.dumps(json_body or {}, sort_keys=True)}|{raw_body or ''}"
        return hashlib.md5(parts.encode()).hexdigest()

    def get_stats(self) -> dict:
        """Return request statistics for progress tracking."""
        return {
            "total_requests": self._total_requests,
            "failed_requests": self._failed_requests,
            "cached_requests": self._cached_requests,
            "success_rate": round(
                (self._total_requests - self._failed_requests) / max(1, self._total_requests) * 100, 1
            ),
            "history_size": len(self.request_history),
        }

    def request(self, method: str, path: str, headers: dict = None,
                params: dict = None, json_body=None, data=None,
                raw_body: str = None, allow_redirects=True,
                skip_dedup: bool = False) -> Optional[RequestRecord]:
        """
        Send an HTTP request and return a RequestRecord.
        All testing modules use this method for consistent request handling.

        Args:
            skip_dedup: If True, bypass the dedup cache (for rate-limit testing).
        """
        self._total_requests += 1
        url = f"{self.base_url}{path}" if path.startswith("/") else path

        req_headers = dict(self.session.headers)
        if headers:
            req_headers.update(headers)

        # Check dedup cache for identical GET requests
        if self._dedup_enabled and method == "GET" and not skip_dedup:
            cache_key = self._make_cache_key(method, url, req_headers, json_body, raw_body)
            if cache_key in self._dedup_cache:
                self._cached_requests += 1
                cached = self._dedup_cache[cache_key]
                self._dedup_cache.move_to_end(cache_key)
                if self.verbose:
                    log.debug(f"[CACHED] {method} {url}")
                return cached

        try:
            if self.delay > 0:
                time.sleep(self.delay)

            body_str = None
            if json_body is not None:
                body_str = json.dumps(json_body)
            elif raw_body is not None:
                body_str = raw_body
            elif data is not None:
                body_str = str(data)

            resp = self.session.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                json=json_body if json_body is not None else None,
                data=raw_body.encode() if raw_body else (data if data else None),
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=allow_redirects,
            )

            record = RequestRecord(
                method=method,
                url=url,
                headers=req_headers,
                body=body_str,
                status_code=resp.status_code,
                response_headers=dict(resp.headers),
                response_body=resp.text,
                elapsed_ms=resp.elapsed.total_seconds() * 1000,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
            )

            self.request_history.append(record)

            if self.verbose:
                log.debug(f"{method} {url} -> {resp.status_code} ({record.elapsed_ms:.0f}ms)")

            # Cache successful GET responses for dedup
            if self._dedup_enabled and method == "GET" and not skip_dedup:
                cache_key = self._make_cache_key(method, url, req_headers, json_body, raw_body)
                self._dedup_cache[cache_key] = record
                if len(self._dedup_cache) > self._dedup_max:
                    self._dedup_cache.popitem(last=False)

            return record

        except requests.exceptions.Timeout:
            self._failed_requests += 1
            log.warning(f"Request timed out: {method} {url}")
            return None
        except requests.exceptions.ConnectionError:
            self._failed_requests += 1
            log.error(f"Connection failed: {method} {url}")
            return None
        except Exception as e:
            self._failed_requests += 1
            log.error(f"Request error: {method} {url} -> {e}")
            return None

    def get(self, path: str, **kwargs) -> Optional[RequestRecord]:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs) -> Optional[RequestRecord]:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs) -> Optional[RequestRecord]:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs) -> Optional[RequestRecord]:
        return self.request("DELETE", path, **kwargs)

    def get_token(self) -> str:
        return self.token

    def set_token(self, token: str):
        """Override the current token (for auth bypass testing)."""
        self.token = token
        self._set_auth_header(token)
