"""
Demo script: Launches the vulnerable API and runs the security scanner against it.

Usage:
    python run_demo.py

This will:
1. Start the vulnerable Flask API on port 5000
2. Wait for it to be ready
3. Run the API Security Tester against it
4. Generate reports in ./reports/
5. Shut down the vulnerable API
"""

import subprocess
import sys
import os
import time
import signal
import requests

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def wait_for_server(url, timeout=15):
    """Wait for the server to be ready."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            resp = requests.get(url, timeout=2)
            if resp.status_code == 200:
                return True
        except (requests.ConnectionError, requests.Timeout):
            pass
        time.sleep(0.5)
    return False


def main():
    print("=" * 60)
    print("  API Security Framework - Demo Runner")
    print("=" * 60)

    # Step 1: Initialize the vulnerable API database
    print("\n[1/4] Initializing vulnerable API database...")
    vuln_api_dir = os.path.join(os.path.dirname(__file__), "vulnerable_api")
    sys.path.insert(0, vuln_api_dir)

    from vulnerable_api.app import init_db
    init_db()
    print("      Database ready.")

    # Step 2: Start the vulnerable API server
    print("\n[2/4] Starting vulnerable API server on port 5000...")
    server_process = subprocess.Popen(
        [sys.executable, "-c",
         "from vulnerable_api.app import app, init_db; init_db(); app.run(host='0.0.0.0', port=5000, debug=False)"],
        cwd=os.path.dirname(__file__),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    if not wait_for_server("http://localhost:5000"):
        print("      ERROR: Server failed to start!")
        server_process.kill()
        sys.exit(1)
    print("      Server running at http://localhost:5000")

    try:
        # Step 3: Authenticate and get token
        print("\n[3/4] Authenticating with test credentials...")
        login_resp = requests.post(
            "http://localhost:5000/api/auth/login",
            json={"username": "john", "password": "password123"}
        )
        token = login_resp.json().get("token", "")
        print(f"      Token obtained: {token[:40]}...")

        # Step 4: Run the security scanner
        print("\n[4/4] Running API Security Tester...")
        print("=" * 60)

        from api_security_tester.core.engine import Engine

        config = {
            "target": {
                "base_url": "http://localhost:5000",
                "spec_file": "",
                "auth": {
                    "type": "jwt",
                    "token": token,
                    "username": "john",
                    "password": "password123",
                    "login_endpoint": "/api/auth/login",
                    "token_field": "token",
                },
            },
            "modules": {
                "auth_bypass": {
                    "enabled": True,
                    "test_none_algorithm": True,
                    "test_expired": True,
                    "test_tampered": True,
                    "test_weak_secrets": [
                        "secret", "password", "123456", "admin", "supersecret",
                        "key", "jwt_secret", "changeme",
                    ],
                },
                "bola_idor": {
                    "enabled": True,
                    "id_range": [1, 10],
                    "id_field_names": ["id", "user_id"],
                    "test_methods": ["GET", "PUT", "DELETE"],
                },
                "fuzzer": {
                    "enabled": True,
                    "max_payloads_per_param": 15,
                    "test_sql_injection": True,
                    "test_xss": True,
                    "test_command_injection": True,
                    "test_type_confusion": True,
                    "test_boundary_values": True,
                    "timeout_seconds": 10,
                },
                "rate_limit": {
                    "enabled": True,
                    "requests_count": 30,
                    "time_window_seconds": 5,
                    "threshold_percentage": 95,
                },
                "data_exposure": {
                    "enabled": True,
                    "check_verbose_errors": True,
                    "check_stack_traces": True,
                    "check_internal_ips": True,
                },
            },
            "reporting": {
                "output_dir": os.path.join(os.path.dirname(__file__), "reports"),
                "formats": ["json", "html"],
                "include_evidence": True,
            },
            "general": {
                "timeout": 10,
                "delay_between_requests": 0.05,
                "user_agent": "API-Security-Tester/1.0",
                "verify_ssl": False,
                "verbose": True,
            },
        }

        # Download and use the OpenAPI spec
        try:
            spec_resp = requests.get("http://localhost:5000/api/openapi.json")
            spec_path = os.path.join(os.path.dirname(__file__), "vulnerable_api", "openapi.json")
            with open(spec_path, "w") as f:
                json.dump(spec_resp.json(), f, indent=2)
            config["target"]["spec_file"] = spec_path
        except Exception:
            pass

        import json

        engine = Engine(config_dict=config)
        engine.setup()

        # Add manual endpoints too
        engine.add_endpoints([
            {"method": "GET", "path": "/api/users"},
            {"method": "GET", "path": "/api/users/{id}"},
            {"method": "POST", "path": "/api/users",
             "request_body": {"schema": {"properties": {"username": {}, "email": {}, "password": {}}}}},
            {"method": "PUT", "path": "/api/users/{id}"},
            {"method": "DELETE", "path": "/api/users/{id}"},
            {"method": "GET", "path": "/api/orders"},
            {"method": "GET", "path": "/api/orders/{id}"},
            {"method": "GET", "path": "/api/search",
             "parameters": [{"name": "q", "in": "query"}]},
            {"method": "GET", "path": "/api/admin/users"},
            {"method": "POST", "path": "/api/echo",
             "request_body": {"schema": {"properties": {"message": {}}}}},
        ])

        findings = engine.run()
        report_paths = engine.generate_report()

        print("\n" + "=" * 60)
        print("REPORTS GENERATED:")
        for fmt, path in report_paths.items():
            print(f"  {fmt.upper()}: {os.path.abspath(path)}")
        print("=" * 60)

    finally:
        # Cleanup
        print("\nShutting down vulnerable API server...")
        server_process.terminate()
        try:
            server_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server_process.kill()
        print("Done.")


if __name__ == "__main__":
    main()
