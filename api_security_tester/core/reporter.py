"""
Professional report generator for API security test results.
Produces JSON, HTML, and Markdown reports with executive summary,
findings grouped by severity and module, evidence, and remediation.

Week 4 enhancements:
- Executive summary with risk score calculation
- OWASP API Top 10 coverage matrix
- Finding deduplication and grouping
- CWE cross-references
- Severity distribution inline SVG chart
- Remediation priority ranking
- Expandable evidence with syntax highlighting
- Scan metadata and statistics
- Markdown report format
- Professional responsive HTML template
"""

import os
import json
import time
import hashlib
from collections import Counter
from api_security_tester.utils.logger import log


SEVERITY_COLORS = {
    "CRITICAL": "#dc3545",
    "HIGH": "#fd7e14",
    "MEDIUM": "#ffc107",
    "LOW": "#17a2b8",
    "INFO": "#6c757d",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

OWASP_API_TOP_10 = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}


def _calculate_risk_score(findings: list) -> dict:
    """
    Calculate overall risk score (0-100) based on findings.
    Weighted by severity: CRITICAL=25, HIGH=15, MEDIUM=8, LOW=3, INFO=1.
    Capped at 100.
    """
    weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 1}
    raw_score = sum(weights.get(f.severity, 0) for f in findings)
    score = min(100, raw_score)

    if score >= 75:
        rating = "CRITICAL"
        description = "Immediate remediation required"
    elif score >= 50:
        rating = "HIGH"
        description = "Significant security issues found"
    elif score >= 25:
        rating = "MEDIUM"
        description = "Moderate security issues to address"
    elif score > 0:
        rating = "LOW"
        description = "Minor issues, generally acceptable"
    else:
        rating = "PASS"
        description = "No significant issues found"

    return {
        "score": score,
        "rating": rating,
        "description": description,
        "max_score": 100,
    }


def _deduplicate_findings(findings: list) -> list:
    """Remove duplicate findings based on title + endpoint + module."""
    seen = set()
    unique = []
    for f in findings:
        key = hashlib.md5(
            f"{f.module}|{f.title}|{f.endpoint}".encode()
        ).hexdigest()
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _get_owasp_coverage(findings: list) -> dict:
    """Map findings to OWASP API Top 10 categories."""
    coverage = {}
    for cat_id, cat_name in OWASP_API_TOP_10.items():
        matching = [
            f for f in findings
            if cat_id.split(":")[0] in (f.owasp_category or "")
        ]
        coverage[cat_id] = {
            "name": cat_name,
            "finding_count": len(matching),
            "covered": len(matching) > 0,
        }
    return coverage


class Reporter:
    """Generates professional JSON, HTML, and Markdown security reports."""

    def __init__(self, config: dict):
        self.config = config
        report_config = config.get("reporting", {})
        self.output_dir = report_config.get("output_dir", "./reports")
        self.formats = report_config.get("formats", ["json", "html"])
        self.include_evidence = report_config.get("include_evidence", True)

    def generate(self, findings: list, scan_info: dict) -> dict:
        """Generate reports in all configured formats."""
        os.makedirs(self.output_dir, exist_ok=True)
        timestamp = time.strftime("%Y%m%d_%H%M%S")

        # Deduplicate findings
        unique_findings = _deduplicate_findings(findings)
        if len(unique_findings) < len(findings):
            log.info(
                f"Deduplicated {len(findings)} findings to {len(unique_findings)}"
            )

        report_paths = {}

        if "json" in self.formats:
            path = os.path.join(self.output_dir, f"api_security_report_{timestamp}.json")
            self._generate_json(unique_findings, scan_info, path)
            report_paths["json"] = path

        if "html" in self.formats:
            path = os.path.join(self.output_dir, f"api_security_report_{timestamp}.html")
            self._generate_html(unique_findings, scan_info, path)
            report_paths["html"] = path

        if "markdown" in self.formats or "md" in self.formats:
            path = os.path.join(self.output_dir, f"api_security_report_{timestamp}.md")
            self._generate_markdown(unique_findings, scan_info, path)
            report_paths["markdown"] = path

        return report_paths

    # ------------------------------------------------------------------
    # JSON Report
    # ------------------------------------------------------------------

    def _generate_json(self, findings: list, scan_info: dict, output_path: str):
        """Generate comprehensive JSON report."""
        risk = _calculate_risk_score(findings)
        owasp = _get_owasp_coverage(findings)

        report = {
            "report_metadata": {
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "framework_version": "1.0",
                "report_format": "json",
            },
            "scan_info": scan_info,
            "risk_assessment": risk,
            "summary": self._get_severity_counts(findings),
            "owasp_coverage": owasp,
            "findings_by_severity": self._group_by_severity(findings),
            "findings_by_module": self._group_by_module(findings),
            "findings": [f.to_dict() for f in findings],
            "remediation_priorities": self._get_remediation_priorities(findings),
        }

        with open(output_path, "w") as f:
            json.dump(report, f, indent=2, default=str)

        log.info(f"JSON report saved: {output_path}")

    # ------------------------------------------------------------------
    # HTML Report
    # ------------------------------------------------------------------

    def _generate_html(self, findings: list, scan_info: dict, output_path: str):
        """Generate professional HTML report with interactive elements."""
        counts = self._get_severity_counts(findings)
        risk = _calculate_risk_score(findings)
        owasp = _get_owasp_coverage(findings)

        # Build severity chart SVG
        severity_chart = self._build_severity_chart_svg(counts)

        # Build OWASP coverage table
        owasp_html = self._build_owasp_table(owasp)

        # Build findings HTML grouped by severity
        findings_html = self._build_findings_html(findings)

        # Build remediation priorities
        priorities_html = self._build_priorities_html(findings)

        # Risk score color
        risk_color = SEVERITY_COLORS.get(risk["rating"], "#6c757d")

        html = HTML_TEMPLATE.format(
            target=self._esc(scan_info.get("target", "")),
            start_time=scan_info.get("start_time", ""),
            duration=scan_info.get("duration_seconds", ""),
            total_requests=scan_info.get("total_requests", 0),
            endpoints_tested=scan_info.get("endpoints_tested", 0),
            critical_count=counts.get("CRITICAL", 0),
            high_count=counts.get("HIGH", 0),
            medium_count=counts.get("MEDIUM", 0),
            low_count=counts.get("LOW", 0),
            info_count=counts.get("INFO", 0),
            total_findings=len(findings),
            risk_score=risk["score"],
            risk_rating=risk["rating"],
            risk_color=risk_color,
            risk_description=risk["description"],
            severity_chart=severity_chart,
            owasp_coverage=owasp_html,
            findings_html=findings_html,
            priorities_html=priorities_html,
            generation_time=time.strftime("%Y-%m-%d %H:%M:%S"),
        )

        with open(output_path, "w") as f:
            f.write(html)

        log.info(f"HTML report saved: {output_path}")

    def _build_severity_chart_svg(self, counts: dict) -> str:
        """Build an inline SVG bar chart for severity distribution."""
        total = sum(counts.values()) or 1
        bars = []
        x = 20
        bar_width = 60
        max_height = 120

        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = counts.get(severity, 0)
            height = max(5, (count / total) * max_height)
            color = SEVERITY_COLORS.get(severity, "#ccc")
            y = 140 - height

            bars.append(
                f'<rect x="{x}" y="{y}" width="{bar_width}" height="{height}" '
                f'fill="{color}" rx="3"/>'
                f'<text x="{x + bar_width//2}" y="{y - 5}" text-anchor="middle" '
                f'font-size="14" font-weight="bold" fill="#333">{count}</text>'
                f'<text x="{x + bar_width//2}" y="158" text-anchor="middle" '
                f'font-size="10" fill="#666">{severity[:4]}</text>'
            )
            x += bar_width + 15

        return (
            f'<svg viewBox="0 0 {x + 10} 170" xmlns="http://www.w3.org/2000/svg" '
            f'style="max-width:400px;width:100%">'
            f'<line x1="15" y1="140" x2="{x}" y2="140" stroke="#ddd" stroke-width="1"/>'
            f'{"".join(bars)}</svg>'
        )

    def _build_owasp_table(self, owasp: dict) -> str:
        """Build OWASP Top 10 coverage HTML table."""
        rows = []
        for cat_id, info in owasp.items():
            status = (
                '<span style="color:#28a745;font-weight:bold">TESTED</span>'
                if info["covered"]
                else '<span style="color:#999">Not tested</span>'
            )
            count_badge = (
                f'<span class="severity-badge" style="background:#17a2b8">'
                f'{info["finding_count"]}</span>'
                if info["finding_count"] > 0 else ""
            )
            rows.append(
                f'<tr><td><strong>{cat_id}</strong></td>'
                f'<td>{info["name"]}</td>'
                f'<td>{status}</td>'
                f'<td>{count_badge}</td></tr>'
            )
        return (
            '<table class="owasp-table"><thead><tr>'
            '<th>ID</th><th>Category</th><th>Status</th><th>Findings</th>'
            '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>'
        )

    def _build_findings_html(self, findings: list) -> str:
        """Build findings HTML with expandable details."""
        html_parts = []

        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            sev_findings = [f for f in findings if f.severity == severity]
            if not sev_findings:
                continue

            color = SEVERITY_COLORS.get(severity, "#6c757d")
            html_parts.append(
                f'<h3 style="color:{color};margin-top:25px">'
                f'{severity} ({len(sev_findings)})</h3>'
            )

            for f in sev_findings:
                evidence_block = ""
                if self.include_evidence and f.evidence:
                    evidence_json = json.dumps(f.evidence, indent=2, default=str)
                    evidence_block = (
                        f'<div class="evidence"><pre>{self._esc(evidence_json)}</pre></div>'
                    )

                cwe_line = (
                    f'<span class="tag">CWE: {f.cwe_id}</span> '
                    if f.cwe_id else ""
                )
                owasp_line = (
                    f'<span class="tag">{f.owasp_category}</span> '
                    if f.owasp_category else ""
                )
                endpoint_display = f"{f.method} {f.endpoint}" if f.endpoint else ""

                # Build confidence badge if available
                confidence_badge = ""
                if f.evidence and isinstance(f.evidence, dict):
                    conf_data = f.evidence.get("confidence", {})
                    if conf_data:
                        conf_label = conf_data.get("label", "")
                        conf_score = conf_data.get("score", 0)
                        conf_color = CONFIDENCE_BADGE_COLORS.get(conf_label, "#6c757d")
                        confidence_badge = (
                            f'<span class="confidence-badge" style="background:{conf_color};'
                            f'color:#fff;padding:2px 8px;border-radius:3px;font-size:11px;'
                            f'margin-left:8px" title="Confidence: {conf_score}/100">'
                            f'Conf: {conf_label} ({conf_score})</span>'
                        )

                html_parts.append(FINDING_TEMPLATE.format(
                    severity=severity,
                    severity_color=color,
                    title=self._esc(f.title),
                    endpoint=self._esc(endpoint_display),
                    description=self._esc(f.description),
                    module=f.module,
                    cwe_line=cwe_line,
                    owasp_line=owasp_line,
                    evidence_block=evidence_block,
                    remediation=self._esc(f.remediation),
                    confidence_badge=confidence_badge,
                ))

        return "".join(html_parts)

    def _build_priorities_html(self, findings: list) -> str:
        """Build remediation priority list."""
        # Group unique remediations by severity
        priorities = []
        seen = set()

        for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 99)):
            if f.remediation and f.remediation not in seen:
                seen.add(f.remediation)
                priorities.append({
                    "severity": f.severity,
                    "title": f.title,
                    "remediation": f.remediation,
                    "color": SEVERITY_COLORS.get(f.severity, "#6c757d"),
                })

        if not priorities:
            return "<p>No specific remediation actions required.</p>"

        items = []
        for i, p in enumerate(priorities[:15], 1):
            items.append(
                f'<div class="priority-item">'
                f'<span class="priority-num">{i}</span>'
                f'<span class="severity-badge" style="background:{p["color"]}">'
                f'{p["severity"]}</span> '
                f'<strong>{self._esc(p["title"])}</strong>'
                f'<p class="priority-rem">{self._esc(p["remediation"])}</p>'
                f'</div>'
            )
        return "".join(items)

    # ------------------------------------------------------------------
    # Markdown Report
    # ------------------------------------------------------------------

    def _generate_markdown(self, findings: list, scan_info: dict, output_path: str):
        """Generate Markdown report."""
        risk = _calculate_risk_score(findings)
        counts = self._get_severity_counts(findings)

        lines = [
            "# API Security Test Report\n",
            f"**Target:** {scan_info.get('target', 'N/A')}  ",
            f"**Date:** {scan_info.get('start_time', time.strftime('%Y-%m-%d %H:%M:%S'))}  ",
            f"**Duration:** {scan_info.get('duration_seconds', 'N/A')}s  ",
            f"**Total Requests:** {scan_info.get('total_requests', 0)}  ",
            f"**Risk Score:** {risk['score']}/100 ({risk['rating']})\n",
            "## Executive Summary\n",
            f"The scan identified **{len(findings)} findings** across "
            f"{scan_info.get('endpoints_tested', 'multiple')} endpoints. "
            f"Risk assessment: **{risk['rating']}** - {risk['description']}.\n",
            "| Severity | Count |",
            "|----------|-------|",
        ]

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            c = counts.get(sev, 0)
            if c > 0:
                lines.append(f"| {sev} | {c} |")

        lines.append(f"| **Total** | **{len(findings)}** |\n")

        # Findings by severity
        lines.append("## Findings\n")
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            sev_findings = [f for f in findings if f.severity == severity]
            if not sev_findings:
                continue

            lines.append(f"### {severity} ({len(sev_findings)})\n")
            for f in sev_findings:
                lines.append(f"#### {f.title}\n")
                if f.endpoint:
                    lines.append(f"**Endpoint:** `{f.method} {f.endpoint}`  ")
                if f.cwe_id:
                    lines.append(f"**CWE:** {f.cwe_id}  ")
                if f.owasp_category:
                    lines.append(f"**OWASP:** {f.owasp_category}  ")
                lines.append(f"\n{f.description}\n")

                if self.include_evidence and f.evidence:
                    lines.append("**Evidence:**")
                    lines.append("```json")
                    lines.append(json.dumps(f.evidence, indent=2, default=str))
                    lines.append("```\n")

                if f.remediation:
                    lines.append(f"**Remediation:** {f.remediation}\n")
                lines.append("---\n")

        with open(output_path, "w") as f:
            f.write("\n".join(lines))

        log.info(f"Markdown report saved: {output_path}")

    # ------------------------------------------------------------------
    # Helper Methods
    # ------------------------------------------------------------------

    def _get_severity_counts(self, findings: list) -> dict:
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def _group_by_severity(self, findings: list) -> dict:
        groups = {}
        for f in findings:
            groups.setdefault(f.severity, []).append(f.title)
        return groups

    def _group_by_module(self, findings: list) -> dict:
        groups = {}
        for f in findings:
            groups.setdefault(f.module, []).append(f.title)
        return groups

    def _get_remediation_priorities(self, findings: list) -> list:
        """Get ordered list of unique remediations by severity."""
        seen = set()
        priorities = []
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 99)):
            if f.remediation and f.remediation not in seen:
                seen.add(f.remediation)
                priorities.append({
                    "priority": len(priorities) + 1,
                    "severity": f.severity,
                    "related_finding": f.title,
                    "remediation": f.remediation,
                })
        return priorities

    @staticmethod
    def _esc(text: str) -> str:
        return (
            str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )


# ======================================================================
# HTML Template
# ======================================================================

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>API Security Test Report</title>
    <style>
        :root {{
            --bg: #0f1117; --surface: #1a1d27; --surface2: #242734;
            --text: #e4e6eb; --text2: #a0a3b1; --border: #2d3041;
            --critical: #dc3545; --high: #fd7e14; --medium: #ffc107;
            --low: #17a2b8; --info: #6c757d; --success: #28a745;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
               background: var(--bg); color: var(--text); line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}

        /* Header */
        .header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
            padding: 40px; border-radius: 16px; margin-bottom: 30px;
            border: 1px solid rgba(255,255,255,0.05);
        }}
        .header h1 {{ font-size: 1.8em; margin-bottom: 8px; letter-spacing: -0.5px; }}
        .header .meta {{ opacity: 0.75; font-size: 0.9em; }}
        .header .meta span {{ margin-right: 20px; }}

        /* Risk Score */
        .risk-banner {{
            display: flex; align-items: center; gap: 25px;
            background: var(--surface); border-radius: 12px; padding: 25px;
            margin-bottom: 25px; border: 1px solid var(--border);
        }}
        .risk-circle {{
            width: 90px; height: 90px; border-radius: 50%;
            display: flex; align-items: center; justify-content: center;
            font-size: 1.8em; font-weight: bold; color: white; flex-shrink: 0;
        }}
        .risk-info h2 {{ font-size: 1.3em; margin-bottom: 4px; }}
        .risk-info p {{ color: var(--text2); }}

        /* Summary Cards */
        .summary-cards {{
            display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 12px; margin-bottom: 30px;
        }}
        .card {{
            background: var(--surface); border-radius: 12px; padding: 18px;
            text-align: center; border: 1px solid var(--border);
        }}
        .card .number {{ font-size: 2.2em; font-weight: 700; }}
        .card .label {{ font-size: 0.8em; color: var(--text2);
                       text-transform: uppercase; letter-spacing: 1px; margin-top: 2px; }}

        /* Sections */
        .section {{ margin-bottom: 30px; }}
        .section-title {{
            font-size: 1.3em; font-weight: 600; margin-bottom: 15px;
            padding-bottom: 8px; border-bottom: 2px solid var(--border);
        }}

        /* OWASP Table */
        .owasp-table {{ width: 100%; border-collapse: collapse; font-size: 0.9em; }}
        .owasp-table th {{ text-align: left; padding: 10px; background: var(--surface2);
                          border-bottom: 1px solid var(--border); color: var(--text2); }}
        .owasp-table td {{ padding: 10px; border-bottom: 1px solid var(--border); }}

        /* Findings */
        .finding {{
            background: var(--surface); border-radius: 10px; margin-bottom: 12px;
            border: 1px solid var(--border); overflow: hidden;
        }}
        .finding-header {{
            padding: 14px 18px; display: flex; align-items: center; gap: 12px;
            cursor: pointer; transition: background 0.2s;
        }}
        .finding-header:hover {{ background: var(--surface2); }}
        .severity-badge {{
            display: inline-block; padding: 3px 10px; border-radius: 20px;
            color: white; font-size: 0.75em; font-weight: 600;
            letter-spacing: 0.5px; min-width: 72px; text-align: center;
        }}
        .finding-title {{ font-weight: 600; flex: 1; }}
        .finding-endpoint {{ color: var(--text2); font-family: 'JetBrains Mono', monospace; font-size: 0.85em; }}
        .finding-body {{
            padding: 0 18px 18px; display: none;
            border-top: 1px solid var(--border);
        }}
        .finding-body p {{ margin: 10px 0; color: var(--text2); }}
        .finding-body .label {{ font-weight: 600; color: var(--text); }}
        .tag {{
            display: inline-block; padding: 2px 8px; border-radius: 4px;
            background: var(--surface2); font-size: 0.8em; margin-right: 6px;
            color: var(--text2);
        }}
        .evidence {{
            background: var(--bg); border-radius: 8px; padding: 14px; margin: 10px 0;
            border: 1px solid var(--border); overflow-x: auto;
        }}
        .evidence pre {{
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.82em; white-space: pre-wrap; word-break: break-all;
            color: var(--text2); margin: 0;
        }}
        .remediation {{
            background: rgba(40, 167, 69, 0.1); border-left: 3px solid var(--success);
            padding: 12px 14px; margin: 10px 0; border-radius: 0 8px 8px 0;
        }}
        .remediation .label {{ color: var(--success); }}

        /* Priorities */
        .priority-item {{
            padding: 12px 16px; margin-bottom: 8px;
            background: var(--surface); border-radius: 8px;
            border: 1px solid var(--border);
        }}
        .priority-num {{
            display: inline-block; width: 24px; height: 24px;
            background: var(--surface2); border-radius: 50%;
            text-align: center; line-height: 24px; font-size: 0.8em;
            margin-right: 8px; font-weight: bold;
        }}
        .priority-rem {{ margin-top: 6px; color: var(--text2); font-size: 0.9em; }}

        /* Chart */
        .chart-container {{
            background: var(--surface); border-radius: 12px;
            padding: 20px; border: 1px solid var(--border); margin-bottom: 20px;
        }}

        /* Footer */
        .footer {{
            text-align: center; padding: 20px; color: var(--text2); font-size: 0.82em;
            border-top: 1px solid var(--border); margin-top: 30px;
        }}

        /* Toggle animation */
        .finding-body.show {{ display: block; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>API Security Test Report</h1>
            <div class="meta">
                <span>Target: {target}</span>
                <span>Date: {start_time}</span>
                <span>Duration: {duration}s</span>
                <span>Requests: {total_requests}</span>
                <span>Endpoints: {endpoints_tested}</span>
            </div>
        </div>

        <div class="risk-banner">
            <div class="risk-circle" style="background:{risk_color}">{risk_score}</div>
            <div class="risk-info">
                <h2>Risk Score: {risk_rating}</h2>
                <p>{risk_description}</p>
                <p style="font-size:0.85em;margin-top:4px">{total_findings} findings across {endpoints_tested} endpoints</p>
            </div>
        </div>

        <div class="summary-cards">
            <div class="card"><div class="number" style="color:var(--critical)">{critical_count}</div><div class="label">Critical</div></div>
            <div class="card"><div class="number" style="color:var(--high)">{high_count}</div><div class="label">High</div></div>
            <div class="card"><div class="number" style="color:var(--medium)">{medium_count}</div><div class="label">Medium</div></div>
            <div class="card"><div class="number" style="color:var(--low)">{low_count}</div><div class="label">Low</div></div>
            <div class="card"><div class="number" style="color:var(--info)">{info_count}</div><div class="label">Info</div></div>
            <div class="card"><div class="number">{total_findings}</div><div class="label">Total</div></div>
        </div>

        <div class="section">
            <div class="section-title">Severity Distribution</div>
            <div class="chart-container">{severity_chart}</div>
        </div>

        <div class="section">
            <div class="section-title">OWASP API Top 10 Coverage</div>
            {owasp_coverage}
        </div>

        <div class="section">
            <div class="section-title">Findings</div>
            {findings_html}
        </div>

        <div class="section">
            <div class="section-title">Remediation Priorities</div>
            {priorities_html}
        </div>

        <div class="footer">
            <p>Generated by API Security Testing Framework v1.0 | {generation_time}</p>
            <p>This report is for authorized security testing only.</p>
        </div>
    </div>
    <script>
        document.querySelectorAll('.finding-header').forEach(function(el) {{
            el.addEventListener('click', function() {{
                var body = this.nextElementSibling;
                body.classList.toggle('show');
            }});
        }});
    </script>
</body>
</html>"""

CONFIDENCE_BADGE_COLORS = {
    "HIGH": "#28a745",
    "MEDIUM": "#ffc107",
    "LOW": "#fd7e14",
    "TENTATIVE": "#dc3545",
}

FINDING_TEMPLATE = """
<div class="finding">
    <div class="finding-header">
        <span class="severity-badge" style="background:{severity_color}">{severity}</span>
        <span class="finding-title">{title}</span>
        {confidence_badge}
        <span class="finding-endpoint">{endpoint}</span>
    </div>
    <div class="finding-body">
        <p>{description}</p>
        <p><span class="label">Module:</span> {module}</p>
        {cwe_line}{owasp_line}
        {evidence_block}
        <div class="remediation">
            <span class="label">Remediation:</span> {remediation}
        </div>
    </div>
</div>"""
