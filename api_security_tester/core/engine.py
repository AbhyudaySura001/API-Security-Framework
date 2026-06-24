"""
Core test orchestration engine.
Coordinates all testing modules, manages scan flow, and collects results.
"""

import time
import yaml
from typing import Optional
from dataclasses import dataclass, field

from api_security_tester.utils.logger import log
from api_security_tester.core.http_client import HTTPClient
from api_security_tester.core.spec_parser import SpecParser
from api_security_tester.core.endpoint_catalogue import EndpointCatalogue
from api_security_tester.core.request_builder import RequestBuilder
from api_security_tester.core.reporter import Reporter
from api_security_tester.modules.auth_bypass import AuthBypassModule
from api_security_tester.modules.bola_idor import BOLAModule
from api_security_tester.modules.fuzzer import FuzzerModule
from api_security_tester.modules.rate_limit import RateLimitModule
from api_security_tester.modules.data_exposure import DataExposureModule
from api_security_tester.utils.confidence import apply_confidence_filter


@dataclass
class Finding:
    """Represents a single security finding."""
    module: str
    severity: str           # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    endpoint: str = ""
    method: str = ""
    evidence: dict = field(default_factory=dict)
    remediation: str = ""
    cwe_id: str = ""
    owasp_category: str = ""

    def to_dict(self):
        return {
            "module": self.module,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "endpoint": self.endpoint,
            "method": self.method,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
        }


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class Engine:
    """
    Main orchestration engine for API security tests.
    Loads config, initializes modules, runs tests, and produces reports.
    """

    def __init__(self, config_path: str = None, config_dict: dict = None):
        if config_dict:
            self.config = config_dict
        elif config_path:
            self.config = self._load_config(config_path)
        else:
            raise ValueError("Either config_path or config_dict must be provided")

        self.client = HTTPClient(self.config)
        self.spec_parser = SpecParser()
        self.catalogue = EndpointCatalogue()
        self.request_builder = RequestBuilder(
            base_url=self.config["target"]["base_url"].rstrip("/")
        )
        self.reporter = Reporter(self.config)
        self.findings = []
        self.scan_start_time = None
        self.scan_end_time = None

    @property
    def endpoints(self):
        """Backward-compatible access to endpoints via catalogue."""
        return self.catalogue.all

    def _load_config(self, config_path: str) -> dict:
        """Load YAML configuration file."""
        try:
            with open(config_path, "r") as f:
                config = yaml.safe_load(f)
            log.info(f"Configuration loaded from {config_path}")
            return config
        except Exception as e:
            log.error(f"Failed to load config: {e}")
            raise

    def setup(self) -> bool:
        """Initialize the engine: authenticate and discover endpoints."""
        log.info("=" * 60)
        log.info("API Security Testing Framework v1.0")
        log.info("=" * 60)
        log.info(f"Target: {self.config['target']['base_url']}")

        # Authenticate
        if not self.client.authenticate():
            log.error("Authentication failed - some tests may not work")

        # Load spec if provided
        spec_file = self.config["target"].get("spec_file", "")
        if spec_file:
            if self.spec_parser.load(spec_file):
                count = self.catalogue.load_from_parser(self.spec_parser, source="spec")
                log.info(f"Loaded {count} endpoints from spec")
            else:
                log.warning("Spec loading failed, will use discovered endpoints")

        # Configure request builder auth from client token
        if self.client.token:
            self.request_builder.set_auth(token=self.client.token)

        return True

    def add_endpoints(self, endpoints: list):
        """
        Manually add endpoints for testing.
        Format: [{"method": "GET", "path": "/api/users"}, ...]
        """
        parser = SpecParser.from_endpoint_list(endpoints)
        self.catalogue.add_many(parser.get_endpoints(), source="manual")

    def run(self, modules: list = None) -> list:
        """
        Run all enabled test modules (or specific ones if specified).
        Returns list of Finding objects.
        """
        self.scan_start_time = time.time()
        self.findings = []

        module_map = {
            "auth_bypass": AuthBypassModule,
            "bola_idor": BOLAModule,
            "fuzzer": FuzzerModule,
            "rate_limit": RateLimitModule,
            "data_exposure": DataExposureModule,
        }

        modules_config = self.config.get("modules", {})

        for module_name, module_class in module_map.items():
            if modules and module_name not in modules:
                continue

            mod_config = modules_config.get(module_name, {})
            if not mod_config.get("enabled", True):
                log.info(f"Skipping disabled module: {module_name}")
                continue

            log.info("")
            log.info(f"{'=' * 50}")
            log.info(f"Running module: {module_name.upper()}")
            log.info(f"{'=' * 50}")

            try:
                module = module_class(
                    client=self.client,
                    config=mod_config,
                    endpoints=self.endpoints,
                    global_config=self.config,
                )
                module_findings = module.run()
                self.findings.extend(module_findings)
                log.info(f"Module {module_name} completed: {len(module_findings)} findings")

            except Exception as e:
                log.error(f"Module {module_name} failed: {e}")
                import traceback
                traceback.print_exc()

        self.scan_end_time = time.time()

        # Apply confidence scoring and false-positive filtering
        pre_filter_count = len(self.findings)
        confidence_config = self.config.get("confidence", {})
        self.findings = apply_confidence_filter(self.findings, confidence_config or None)
        filtered_count = pre_filter_count - len(self.findings)
        if filtered_count > 0:
            log.info(f"Confidence filter removed {filtered_count} low-confidence/false-positive findings")

        # Sort findings by severity
        self.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

        self._print_summary()
        return self.findings

    def generate_report(self) -> dict:
        """Generate reports in configured formats."""
        scan_info = {
            "target": self.config["target"]["base_url"],
            "start_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.scan_start_time)),
            "end_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.scan_end_time)),
            "duration_seconds": round(self.scan_end_time - self.scan_start_time, 2),
            "total_findings": len(self.findings),
            "total_requests": len(self.client.request_history),
            "endpoints_tested": len(self.endpoints),
            "request_stats": self.client.get_stats(),
        }

        report_paths = self.reporter.generate(self.findings, scan_info)
        return report_paths

    def _print_summary(self):
        """Print a summary of findings to console."""
        duration = self.scan_end_time - self.scan_start_time

        log.info("")
        log.info("=" * 60)
        log.info