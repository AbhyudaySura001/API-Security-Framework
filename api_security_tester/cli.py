"""
CLI entry point for the API Security Testing Framework.

Usage:
    python -m api_security_tester --target http://localhost:5000
    python -m api_security_tester --config config/default_config.yaml
    python -m api_security_tester --target http://localhost:5000 --modules auth_bypass,fuzzer
"""

import argparse
import sys
import os
import yaml

from api_security_tester.core.engine import Engine
from api_security_tester.utils.logger import log, setup_logger


BANNER = r"""
    _    ____ ___   ____                       _ _
   / \  |  _ \_ _| / ___|  ___  ___ _   _ _ __(_) |_ _   _
  / _ \ | |_) | |  \___ \ / _ \/ __| | | | '__| | __| | | |
 / ___ \|  __/| |   ___) |  __/ (__| |_| | |  | | |_| |_| |
/_/   \_\_|  |___| |____/ \___|\___|\__,_|_|  |_|\__|\__, |
                                                      |___/
  ╔══════════════════════════════════════════════════════════╗
  ║  API Security Testing Framework v1.0                    ║
  ║  OWASP API Top 10 Coverage | JWT | BOLA | Fuzzing       ║
  ║  For authorized testing only.                           ║
  ╚══════════════════════════════════════════════════════════╝
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="API Security Testing Framework - OWASP API Top 10",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python -m api_security_tester --target http://localhost:5000\n"
               "  python -m api_security_tester --config config/custom.yaml\n"
               "  python -m api_security_tester --target http://localhost:5000 --modules auth_bypass,bola_idor\n"
    )

    parser.add_argument(
        "--target", "-t",
        help="Target base URL (e.g., http://localhost:5000)"
    )
    parser.add_argument(
        "--config", "-c",
        default="config/default_config.yaml",
        help="Path to YAML config file (default: config/default_config.yaml)"
    )
    parser.add_argument(
        "--modules", "-m",
        help="Comma-separated list of modules to run (auth_bypass,bola_idor,fuzzer,rate_limit,data_exposure)"
    )
    parser.add_argument(
        "--spec", "-s",
        help="Path to OpenAPI/Swagger spec file (.json)"
    )
    parser.add_argument(
        "--token",
        help="Pre-authenticated JWT/Bearer token"
    )
    parser.add_argument(
        "--username", "-u",
        help="Username for authentication"
    )
    parser.add_argument(
        "--password", "-p",
        help="Password for authentication"
    )
    parser.add_argument(
        "--output", "-o",
        default="./reports",
        help="Output directory for reports (default: ./reports)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output"
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Minimal output (findings only)"
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip report generation"
    )

    return parser.parse_args()


def build_config(args) -> dict:
    """Build configuration from CLI args + config file."""
    # Load base config
    config = {}
    if os.path.exists(args.config):
        with open(args.config, "r") as f:
            config = yaml.safe_load(f)
        log.info(f"Loaded config from {args.config}")
    else:
        log.warning(f"Config file not found: {args.config}, using defaults")
        config = _default_config()

    # Override with CLI args
    if args.target:
        config["target"]["base_url"] = args.target
    if args.token:
        config["target"]["auth"]["token"] = args.token
    if args.username:
        config["target"]["auth"]["username"] = args.username
    if args.password:
        config["target"]["auth"]["password"] = args.password
    if args.spec:
        config["target"]["spec_file"] = args.spec
    if args.output:
        config["reporting"]["output_dir"] = args.output
    if args.verbose:
        config["general"]["verbose"] = True
    if args.quiet:
        config["general"]["verbose"] = False

    return config


def _default_config() -> dict:
    """Minimal default configuration."""
    return {
        "target": {
            "base_url": "http://localhost:5000",
            "spec_file": "",
            "auth": {
                "type": "jwt",
                "token": "",
                "username": "",
                "password": "",
                "login_endpoint": "/api/auth/login",
                "token_field": "token",
            },
        },
        "modules": {
            "auth_bypass": {"enabled": True},
            "bola_idor": {"enabled": True, "id_range": [1, 20]},
            "fuzzer": {"enabled": True, "max_payloads_per_param": 25},
            "rate_limit": {"enabled": True, "requests_count": 50},
            "data_exposure": {"enabled": True},
        },
        "reporting": {
            "output_dir": "./reports",
            "formats": ["json", "html"],
            "include_evidence": True,
        },
        "general": {
            "timeout": 15,
            "delay_between_requests": 0.1,
            "user_agent": "API-Security-Tester/1.0",
            "verify_ssl": False,
            "verbose": True,
        },
    }


def main():
    print(BANNER)

    args = parse_args()
    config = build_config(args)

    # Validate target
    target = config["target"]["base_url"]
    if not target or target == "http://localhost:5000" and not args.target:
        log.warning("No target specified. Use --target <URL> or set in config file.")

    # Parse modules
    selected_modules = None
    if args.modules:
        selected_modules = [m.strip() for m in args.modules.split(",")]
        log.info(f"Running selected modules: {selected_modules}")

    try:
        # Initialize engine
        engine = Engine(config_dict=config)
        engine.setup()

        # Add default endpoints if no spec is provided
        if not config["target"].get("spec_file") and not engine.endpoints:
            engine.add_endpoints([
                {"method": "GET", "path": "/api/users"},
                {"method": "GET", "path": "/api/users/{id}"},
                {"method": "POST", "path": "/api/users",
                 "parameters": [],
                 "request_body": {"schema": {"properties": {"username": {}, "email": {}, "password": {}}}}},
                {"method": "PUT", "path": "/api/users/{id}"},
                {"method": "DELETE", "path": "/api/users/{id}"},
                {"method": "GET", "path": "/api/orders"},
                {"method": "GET", "path": "/api/orders/{id}"},
                {"method": "GET", "path": "/api/admin/users"},
            ])

        # Run tests
        findings = engine.run(modules=selected_modules)

        # Generate reports
        if not args.no_report:
            report_paths = engine.generate_report()
            log.info("")
            for fmt, path in report_paths.items():
                log.info(f"Report ({fmt}): {os.path.abspath(path)}")

        # Return non-zero exit code if critical/high findings
        critical_high = sum(1 for f in findings if f.severity in ("CRITICAL", "HIGH"))
        if critical_high > 0:
            log.info(f"\n{critical_high} CRITICAL/HIGH findings detected!")
            sys.exit(1)
        else:
            sys.exit(0)

    except KeyboardInterrupt:
        log.warning("\nScan interrupted by user")
        sys.exit(130)
    except Exception as e:
        log.error(f"Fatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(2)


if __name__ == "__main__":
    main()
