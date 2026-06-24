#!/usr/bin/env python3
"""
run_vapi_scan.py — Ready-to-run scan script for OWASP vAPI.

vAPI maps each endpoint group to one OWASP API Top 10 category,
making it ideal for validating detection coverage.

Usage:
    1. Start vAPI:
         docker compose up -d        (from the vAPI repo directory)
    2. Run this script:
         python run_vapi_scan.py

    Optional flags:
         --base-url http://HOST:PORT   Override vAPI URL  (default: http://localhost)
         --modules auth_bypass,bola    Run only specific modules
         --api-range 1-5               Test only api1 through api5 endpoints

Reports are written to  ./reports/vapi/
"""

import os
import sys
import json
import time
import argparse
import requests
import yaml

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from api_security_tester.core.engine import Engine
from api_security_tester.utils.logger import log


DEFAULT_BASE_URL = "http://localhost"
CONFIG_PATH = os.path.join(PROJECT_ROOT, "config", "vapi_config.yaml")

# vAPI uses per-endpoint auth; we'll collect tokens per API section
VAPI_USERS = {
    "api1": {"username": "testuser1", "password": "testpass1"},
    "api2": {"email": "test@vapi.com", "password": "testpass"},
    "api5": {"username": "bfla_user", "password": "pass123", "credit": "100"},
    "api6": {"username": "coupon_user", "password": "test123"},
}


def check_vapi_alive(base_url: str, retries: int = 3) -> bool:
    """Verify vAPI is reachable."""
    for attempt in range(retries):
        try:
            r = requests.get(f"{base_url}/vapi", timeout=5)
            if r.status_code < 500:
                log.info(f"vAPI is reachable at {base_url}")
                return True
        except requests.ConnectionError:
            pass

        # Also try common alternative paths
        try:
            r = requests.get(f"{base_url}/", timeout=5)
            if r.status_code < 500:
                log.info(f"vAPI is reachable at {base_url}")
                return True
        except requests.ConnectionError:
            log.warning(f"Connection attempt {attempt+1}/{retries} failed, retrying in 3s...")
            time.sleep(3)
    return False


def setup_vapi_users(base_url: str) -> dict:
    """
    Register users and collect auth tokens for each vAPI section.
    Returns {api_section: token} where available.
    """
    tokens = {}

    # API1 — simple username/password auth, register then use
    try:
        r = requests.post(f"{base_url}/vapi/api1/user",
                          json=VAPI_USERS["api1"], timeout=10)
        if r.status_code in (200, 201):
            data = r.json()
            # API1 may return an auth token or just user info
            if "token" in data:
                tokens["api1"] = data["token"]
            log.info("API1 user created")
        elif r.status_code == 409:
            log.info("API1 user already exists")
    except Exception as e:
        log.warning(f"API1 user setup: {e}")

    # API2 — login endpoint
    try:
        r = requests.post(f"{base_url}/vapi/api2/user/login",
                          json=VAPI_USERS["api2"], timeout=10)
        if r.status_code == 200:
            data = r.json()
            token = data.get("token", "")
            if token:
                tokens["api2"] = token
                log.info("API2 auth token obtained")
    except Exception as e:
        log.warning(f"API2 login: {e}")

    # API5 — create user
    try:
        r = requests.post(f"{base_url}/vapi/api5/user",
                          json=VAPI_USERS["api5"], timeout=10)
        if r.status_code in (200, 201):
            data = r.json()
            if "token" in data:
                tokens["api5"] = data["token"]
            log.info("API5 user created")
    except Exception as e:
        log.warning(f"API5 user setup: {e}")

    # API6 — create user + login
    try:
        requests.post(f"{base_url}/vapi/api6/user",
                      json=VAPI_USERS["api6"], timeout=10)
        r = requests.post(f"{base_url}/vapi/api6/user/login",
                          json=VAPI_USERS["api6"], timeout=10)
        if r.status_code == 200:
            data = r.json()
            if "token" in data:
                tokens["api6"] = data["token"]
                log.info("API6 auth token obtained")
    except Exception as e:
        log.warning(f"API6 setup: {e}")

    return tokens


def load_config(base_url: str) -> dict:
    """Load vapi_config.yaml and patch the base URL."""
    with open(CONFIG_PATH) as f:
        config = yaml.safe_load(f)
    config["target"]["base_url"] = base_url

    out_dir = config.get("reporting", {}).get("output_dir", "./reports/vapi")
    os.makedirs(out_dir, exist_ok=True)

    return config


def extract_endpoints(config: dict, api_range: tuple = None) -> list:
    """Pull endpoint list from config, optionally filtering by API range."""
    raw = config.pop("endpoints", [])
    endpoints = []
    for ep in raw:
        path = ep.get("path", "")

        # Filter by API range if specified
        if api_range:
            lo, hi = api_range
            # Extract api number from path like /vapi/api4/...
            import re
            m = re.search(r'/api(\d+)/', path)
            if m:
                num = int(m.group(1))
                if num < lo or num > hi:
                    continue

        endpoints.append({
            "method": ep.get("method", "GET"),
            "path": path,
            "description": ep.get("description", ""),
        })
    return endpoints


def parse_api_range(range_str: str) -> tuple:
    """Parse '1-5' into (1, 5) or '3' into (3, 3)."""
    if not range_str:
        return None
    if "-" in range_str:
        parts = range_str.split("-")
        return (int(parts[0]), int(parts[1]))
    return (int(range_str), int(range_str))


def main():
    parser = argparse.ArgumentParser(description="Run API security scan against OWASP vAPI")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="vAPI base URL")
    parser.add_argument("--modules", default="", help="Comma-separated module list")
    parser.add_argument("--api-range", default="", help="API range to test (e.g., 1-5 or 3)")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    api_range = parse_api_range(args.api_range)

    print("=" * 65)
    print("  API Security Framework — vAPI Scan")
    print("  (OWASP API Top 10 Exercise Platform)")
    print("=" * 65)
    print(f"  Target    : {base_url}")
    print(f"  Config    : {CONFIG_PATH}")
    if api_range:
        print(f"  API Range : api{api_range[0]} - api{api_range[1]}")
    print()

    # 1. Check vAPI is running
    if not check_vapi_alive(base_url):
        print("\n[ERROR] Cannot reach vAPI. Make sure it's running:")
        print("    cd /path/to/vapi")
        print("    docker compose up -d")
        sys.exit(1)

    # 2. Setup users and collect tokens
    tokens = setup_vapi_users(base_url)
    if tokens:
        print(f"  Auth tokens obtained for: {', '.join(tokens.keys())}")
    else:
        print("  [WARNING] No auth tokens obtained — some tests may fail.")

    # 3. Load config and build engine
    config = load_config(base_url)

    # Use the first available token as default auth
    if tokens:
        first_token = list(tokens.values())[0]
        config["target"]["auth"]["token"] = first_token

    endpoints = extract_endpoints(config, api_range)

    engine = Engine(config_dict=config)
    engine.setup()

    if endpoints:
        engine.add_endpoints(endpoints)
        log.info(f"Loaded {len(endpoints)} vAPI endpoints for testing")

    # 4. Run scan
    modules_to_run = [m.strip() for m in args.modules.split(",") if m.strip()] or None

    print("\n" + "-" * 65)
    print("  Starting scan...")
    print("-" * 65 + "\n")

    start = time.time()
    findings = engine.run(modules=modules_to_run)
    duration = time.time() - start

    # 5. Generate reports
    report_paths = engine.generate_report()

    # 6. OWASP coverage analysis
    owasp_hits = {}
    for f in findings:
        cat = getattr(f, "owasp_category", "")
        if cat:
            prefix = cat.split()[0] if cat else ""
            owasp_hits[prefix] = owasp_hits.get(prefix, 0) + 1

    # 7. Summary
    print("\n" + "=" * 65)
    print("  SCAN COMPLETE")
    print("=" * 65)
    print(f"  Duration       : {duration:.1f}s")
    print(f"  Findings       : {len(findings)}")
    print(f"  Endpoints      : {len(endpoints)}")

    severity_counts = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = severity_counts.get(sev, 0)
        if count:
            print(f"    {sev:10s} : {count}")

    if owasp_hits:
        print()
        print("  OWASP API Top 10 Coverage:")
        for i in range(1, 11):
            cat = f"API{i}:2023"
            hits = owasp_hits.get(cat, 0)
            status = f"{hits} findings" if hits else "no findings"
            print(f"    {cat} : {status}")

    print()
    print("  Reports:")
    for fmt, path in report_paths.items():
        print(f"    {fmt:10s} : {path}")
    print("=" * 65)


if __name__ == "__main__":
    main()
