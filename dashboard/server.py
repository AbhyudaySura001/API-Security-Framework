#!/usr/bin/env python3
"""
API Security Framework — Dashboard Backend Server.

Provides REST API endpoints for:
- Viewing scan results (JSON reports)
- Managing scan configurations
- Launching new scans
- Fetching OWASP coverage data

Runs on Flask at http://localhost:5001
"""

import os
import sys
import json
import glob
import time
import threading
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

app = Flask(__name__, static_folder="static", static_url_path="")
CORS(app)

REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")

# Track running scans
active_scans = {}


# ─── Static Frontend ─────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory("static", "index.html")


# ─── Report Endpoints ────────────────────────────────────────

@app.route("/api/reports")
def list_reports():
    """List all available scan reports."""
    reports = []
    for root, dirs, files in os.walk(REPORTS_DIR):
        for f in files:
            if f.endswith(".json"):
                filepath = os.path.join(root, f)
                try:
                    with open(filepath) as fh:
                        data = json.load(fh)
                    rel_path = os.path.relpath(filepath, REPORTS_DIR)
                    reports.append({
                        "id": rel_path.replace("\\", "/").replace(".json", ""),
                        "filename": f,
                        "path": rel_path.replace("\\", "/"),
                        "target": data.get("scan_info", {}).get("target", "unknown"),
                        "date": data.get("scan_info", {}).get("start_time", ""),
                        "total_findings": len(data.get("findings", [])),
                        "risk_score": data.get("risk_assessment", {}).get("score", 0),
                        "risk_rating": data.get("risk_assessment", {}).get("rating", "N/A"),
                    })
                except Exception:
                    continue

    reports.sort(key=lambda r: r["date"], reverse=True)
    return jsonify(reports)


@app.route("/api/reports/<path:report_id>")
def get_report(report_id):
    """Get full report data by ID."""
    filepath = os.path.join(REPORTS_DIR, report_id + ".json")
    if not os.path.exists(filepath):
        return jsonify({"error": "Report not found"}), 404

    with open(filepath) as f:
        data = json.load(f)
    return jsonify(data)


@app.route("/api/reports/<path:report_id>/html")
def get_report_html(report_id):
    """Get the HTML version of a report."""
    filepath = os.path.join(REPORTS_DIR, report_id + ".html")
    if not os.path.exists(filepath):
        return jsonify({"error": "HTML report not found"}), 404

    with open(filepath) as f:
        content = f.read()
    return content, 200, {"Content-Type": "text/html"}


# ─── Config Endpoints ────────────────────────────────────────

@app.route("/api/configs")
def list_configs():
    """List available scan configurations."""
    configs = []
    for f in glob.glob(os.path.join(CONFIG_DIR, "*.yaml")) + glob.glob(os.path.join(CONFIG_DIR, "*.yml")):
        name = os.path.basename(f)
        configs.append({
            "name": name,
            "path": f,
            "size": os.path.getsize(f),
        })
    return jsonify(configs)


@app.route("/api/configs/<name>")
def get_config(name):
    """Get config file contents."""
    import yaml
    filepath = os.path.join(CONFIG_DIR, name)
    if not os.path.exists(filepath):
        return jsonify({"error": "Config not found"}), 404

    with open(filepath) as f:
        data = yaml.safe_load(f)
    return jsonify(data)


# ─── Scan Endpoints ──────────────────────────────────────────

@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    """Launch a new scan in background."""
    body = request.json or {}
    config_name = body.get("config", "default_config.yaml")
    modules = body.get("modules", None)

    scan_id = f"scan_{int(time.time())}"
    active_scans[scan_id] = {
        "status": "starting",
        "config": config_name,
        "started": time.strftime("%Y-%m-%d %H:%M:%S"),
        "findings": 0,
        "log": [],
    }

    def run_scan():
        try:
            import yaml
            from api_security_tester.core.engine import Engine

            active_scans[scan_id]["status"] = "running"
            config_path = os.path.join(CONFIG_DIR, config_name)

            with open(config_path) as f:
                config = yaml.safe_load(f)

            # Pop endpoints if present (they go via add_endpoints)
            endpoints = config.pop("endpoints", [])
            ep_list = [{"method": e.get("method", "GET"), "path": e.get("path", "")}
                       for e in endpoints]

            engine = Engine(config_dict=config)
            engine.setup()
            if ep_list:
                engine.add_endpoints(ep_list)

            mod_list = [m.strip() for m in modules.split(",") if m.strip()] if modules else None
            findings = engine.run(modules=mod_list)
            report_paths = engine.generate_report()

            active_scans[scan_id]["status"] = "completed"
            active_scans[scan_id]["findings"] = len(findings)
            active_scans[scan_id]["report_paths"] = {k: os.path.relpath(v, REPORTS_DIR)
                                                      for k, v in report_paths.items()}

        except Exception as e:
            active_scans[scan_id]["status"] = "error"
            active_scans[scan_id]["error"] = str(e)

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()

    return jsonify({"scan_id": scan_id, "status": "starting"})


@app.route("/api/scan/status/<scan_id>")
def scan_status(scan_id):
    """Get scan status."""
    if scan_id not in active_scans:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(active_scans[scan_id])


@app.route("/api/scan/active")
def active_scan_list():
    """List all scans (active and completed)."""
    return jsonify(active_scans)


# ─── Stats Endpoint ──────────────────────────────────────────

@app.route("/api/stats")
def project_stats():
    """Return overall project statistics."""
    total_reports = 0
    total_findings = 0
    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for root, dirs, files in os.walk(REPORTS_DIR):
        for f in files:
            if f.endswith(".json"):
                try:
                    with open(os.path.join(root, f)) as fh:
                        data = json.load(fh)
                    total_reports += 1
                    for finding in data.get("findings", []):
                        sev = finding.get("severity", "INFO")
                        total_findings += 1
                        severity_totals[sev] = severity_totals.get(sev, 0) + 1
                except Exception:
                    continue

    return jsonify({
        "total_reports": total_reports,
        "total_findings": total_findings,
        "severity_totals": severity_totals,
        "configs_available": len(glob.glob(os.path.join(CONFIG_DIR, "*.yaml"))),
        "modules": ["auth_bypass", "bola_idor", "fuzzer", "rate_limit", "data_exposure"],
    })


if __name__ == "__main__":
    os.makedirs(REPORTS_DIR, exist_ok=True)
    print("=" * 55)
    print("  API Security Framework — Dashboard")
    print("  http://localhost:5001")
    print("=" * 55)
    app.run(host="0.0.0.0", port=5001, debug=True)
