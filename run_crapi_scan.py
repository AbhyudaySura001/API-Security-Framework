#!/usr/bin/env python3
"""
run_crapi_scan.py — Ready-to-run scan script for OWASP crAPI.

Usage:
    1. Start crAPI:
         docker compose up -d        (from the crAPI repo directory)
    2. Wait ~60s for all services to start.
    3. Run this script:
         python run_crapi_scan.py

    Optional flags:
         --base-url http://HOST:PORT   Override crAPI URL  (default: http://localhost:8888)
         --modules auth_bypass,bola    Run only specific modules
         --skip-registration           Skip user registration (if user already exists)

Reports are written to  ./reports/crapi/
"""

import os
import sys
import json
import time
import argparse
import requests
import yaml

# Ensure project root is on PYTHONPATH
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from api_security_tester.core.engine import Engine
from api_security_tester.utils.logger import log


# ─── Defaults ────────────────────────────────────────────────
DEFAULT_BASE_URL = "http://localhost:8888"
CONFIG_PATH = os.path.join(PROJECT_ROOT, "config", "crapi_config.yaml")

TEST_USER = {
    "name": "SecurityTester",
    "email": "tester@example.com",
    "number": "9876543210",
    "password": "Test1234!",
}


# ─── Helper Functions ────────────────────────────────────────

def check_crapi_alive(base_url: str, retries: int = 3) -> bool:
    """Verify crAPI is reachable before scanning."""
    for attempt in range(retries):
        try:
            r = requests.get(f"{base_url}/identity/api/auth/signup", timeout=5)
            if r.status_code in (200, 405, 404, 500):
                log.info(f"crAPI is reachable at {base_url}")
                return True
        except requests.ConnectionError:
            log.warning(f"Connection attempt {attempt+1}/{retries} failed, retrying in 5s...")
            time.sleep(5)
    return False


def register_user(base_url: str) -> bool:
    """Register the test user in crAPI. Idempotent — ignores 'already exists' errors."""
    url = f"{base_url}/identity/api/auth/signup"
    try:
        r = requests.post(url, json=TEST_USER, timeout=10)
        if r.status_code in (200, 201):
            log.info(f"Registered test user: {TEST_USER['email']}")
            return True
        elif r.status_code == 409 or "already" in r.text.lower():
            log.info(f"Test user already exists: {TEST_USER['email']}")
            return True
        else:
            log.warning(f"Registration returned {r.status_code}: {r.text[:200]}")
            return True  # Continue anyway — user might already exist
    except Exception as e:
        log.error(f"Registration failed: {e}")
        return False


def get_auth_token(base_url: str) -> str:
    """Authenticate and return JWT token."""
    url = f"{base_url}/identity/api/auth/login"
    creds = {"email": TEST_USER["email"], "password": TEST_USER["password"]}
    try:
        r = requests.post(url, json=creds, timeout=10)
        if r.status_code == 200:
            data = r.json()
            token = data.get("token", "")
            if token:
                log.info("Obtained JWT token successfully")
                return token
        log.error(f"Login failed ({r.status_code}): {r.text[:200]}")
    except Exception as e:
        log.error(f"Login request failed: {e}")
    return ""


def load_config(base_url: str) -> dict:
    """Load crapi_config.yaml and patch the base URL + auth credentials."""
    with open(CONFIG_PATH) as f:
        config = yaml.safe_load(f)

    config["target"]["base_url"] = base_url
    config["target"]["auth"]["username"] = TEST_USER["email"]
    config["target"]["auth"]["password"] = TEST_USER["password"]

    # Ensure report output dir exists
    out_dir = config.get("reporting", {}).get("output_dir", "./reports/crapi")
    os.makedirs(out_dir, exist_ok=True)

    return config


def extract_endpoints(config: dict) -> list:
    """Pull the manually defined endpoint list from config."""
    raw = config.pop("endpoints", [])
    endpoints = []
    for ep in raw:
        endpoints.append({
            "method": ep.get("method", "GET"),
            "path": ep.get("path", ""),
            "description": ep.get("description", ""),
        })
    return endpoints


# ─── Main ────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Run API security scan against OWASP crAPI")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="crAPI base URL")
    parser.add_argument("--modules", default="", help="Comma-separated module list (default: all)")
    parser.add_argument("--skip-registration", action="store_true", help="Skip user registration")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")

    print("=" * 65)
    print("  API Security Framework — crAPI Scan")
    print("=" * 65)
    print(f"  Target : {base_url}")
    print(f"  Config : {CONFIG_PATH}")
    print()

    # 1. Check crAPI is running
    if not check_crapi_alive(base_url):
        print("\n[ERROR] Cannot reach crAPI. Make sure it's running:")
        print("    cd /path/to/crAPI")
        print("    docker compose up -d")
        print("    # Wait ~60 seconds for services to start")
        sys.exit(1)

    # 2. Register test user
    if not args.skip_registration:
        register_user(base_url)

    # 3. Authenticate
    token = get_auth_token(base_url)
    if not token:
        print("\n[WARNING] Could not obtain JWT token.")
        print("  Scan will continue but authenticated endpoints may fail.")
        print("  Try registering manually at the crAPI UI first.\n")

    # 4. Load config and build engine
    config = load_config(base_url)
    if token:
        config["target"]["auth"]["token"] = token

    endpoints = extract_endpoints(config)

    engine = Engine(config_dict=config)
    engine.setup()

    if endpoints:
        engine.add_endpoints(endpoints)
        log.info(f"Loaded {len(endpoints)} crAPI endpoints for testing")

    # 5. Run scan
    modules_to_run = [m.strip() for m in args.modules.split(",") if m.strip()] or None

    print("\n" + "-" * 65)
    print("  Starting scan...")
    print("-" * 65 + "\n")

    start = time.time()
    findings = engine.run(modules=modules_to_run)
    duration = time.time() - start

    # 6. Generate reports
    report_paths = engine.generate_report()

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

    print()
    print("  Reports:")
    for fmt, path in report_paths.items():
        print(f"    {fmt:10s} : {path}")
    print("=" * 65)


if __name__ == "__main__":
    main()
